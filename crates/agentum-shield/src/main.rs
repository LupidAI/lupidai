mod audit_buffer;
mod ca;
mod ca_install;
mod cost;
mod gateway_supervisor;
mod heartbeat;
mod llm_discover;
mod mcp_autoconfig;
mod netfilter;
#[cfg(all(target_os = "linux", feature = "linux-netns"))]
mod netns;
mod pdp;
mod platform;
mod register;
mod shield;
mod shield_state;
mod spawn;
mod system_proxy;
mod templates;
mod tui;
mod vault;
mod worktree;
#[cfg(test)]
mod test_env;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::info;

#[derive(Parser)]
#[command(name = "agentum-shield", about = "Govern any CLI agent via Agentum")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch and govern a child process
    Run {
        /// Gateway API URL (e.g. http://localhost:7071)
        #[arg(long, env = "AGENTUM_GATEWAY")]
        gateway: String,

        /// Agent name
        #[arg(long)]
        name: String,

        /// Agent purpose description
        #[arg(long)]
        purpose: String,

        /// Operator API key (falls back to AGENTUM_API_KEY env)
        #[arg(long, env = "AGENTUM_API_KEY")]
        api_key: String,

        /// Heartbeat interval in seconds
        #[arg(long, default_value = "30")]
        heartbeat_interval_secs: u64,

        /// Gateway proxy port (default: 7070)
        #[arg(long, default_value = "7070")]
        proxy_port: u16,

        /// Vault secret mappings (ENV_NAME=secret/service_name)
        #[arg(long)]
        vault_secret: Vec<String>,

        /// Per-session budget in USD. When set, the CostTracker enforces this
        /// cap — once cumulative spend crosses `budget`, the cost poll loop
        /// flips the tracker to "exceeded" and the gateway is expected to
        /// emit policy_deny / kill the session. Unset = no cap (observe-only).
        #[arg(long)]
        budget: Option<f64>,

        /// Command and arguments to run
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },

    /// Launch multiple agents in parallel on separate tasks
    Launch {
        /// Gateway API URL
        #[arg(long, env = "AGENTUM_GATEWAY")]
        gateway: String,

        /// Operator API key
        #[arg(long, env = "AGENTUM_API_KEY")]
        api_key: String,

        /// Number of parallel agents
        #[arg(long, default_value = "1")]
        fan_out: usize,

        /// Comma-separated task list
        #[arg(long)]
        tasks: String,

        /// Per-session budget in USD
        #[arg(long)]
        budget: Option<f64>,

        /// Template name to use
        #[arg(long)]
        template: Option<String>,

        /// Create GitHub PR on completion
        #[arg(long)]
        auto_pr: bool,

        /// Show real-time TUI dashboard (suppresses agent stdout)
        #[arg(long)]
        dashboard: bool,

        /// Gateway proxy port (default: 7070)
        #[arg(long, default_value = "7070")]
        proxy_port: u16,

        /// Command to run for each agent
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },

    /// Review diff from agent worktree
    Review {
        /// Branch name (default: agentum/latest)
        #[arg(long)]
        branch: Option<String>,
    },

    /// Apply (merge) agent worktree changes
    Apply {
        /// Branch name (default: agentum/latest)
        #[arg(long)]
        branch: Option<String>,
    },

    /// Discard agent worktree changes
    Discard {
        /// Branch name (default: agentum/latest)
        #[arg(long)]
        branch: Option<String>,
    },

    /// Manage agent templates
    Template {
        #[command(subcommand)]
        action: TemplateAction,
    },

    /// Real-time multi-agent TUI dashboard. When `--gateway` and `--api-key`
    /// are provided, the dashboard polls the control plane for active sessions
    /// and renders one row per running agent; otherwise it starts with an
    /// empty list (use `agentum launch --dashboard` for a self-contained run).
    Dashboard {
        /// Gateway API URL (e.g. http://localhost:7071). Optional. When set
        /// alongside `--api-key`, the dashboard polls `/api/v1/sessions?status=active`.
        #[arg(long, env = "AGENTUM_GATEWAY")]
        gateway: Option<String>,

        /// Operator API key for session discovery. Required when `--gateway` is set.
        #[arg(long, env = "AGENTUM_API_KEY")]
        api_key: Option<String>,

        /// Session-poll interval in seconds (minimum 1).
        #[arg(long, default_value = "5")]
        poll_interval_secs: u64,
    },

    /// Run the Agentum Shield daemon (device-level governance, always-on)
    Shield {
        /// R06: project enrolment token from the console
        /// (`lpe1.<gateway>.<key>`). On its own it is enough to onboard: the
        /// central URL and the enrol key both come from it.
        #[arg(long, env = "AGENTUM_ENROL_TOKEN")]
        token: Option<String>,

        /// Gateway API URL (e.g. http://localhost:7071). Optional with an
        /// lpe1 `--token`; when given it must match the token's gateway.
        #[arg(long, env = "AGENTUM_GATEWAY")]
        gateway: Option<String>,

        /// Enrol / operator API key (legacy; prefer `--token`). An lpe1 token
        /// is also accepted here.
        #[arg(long, env = "AGENTUM_API_KEY")]
        api_key: Option<String>,

        /// Legacy explicit-proxy port. The endpoint data plane
        /// (agentum-shield-proxy via intercept.sh) listens on 7073, and that
        /// is the only port Shield ever writes into a system-wide
        /// HTTPS_PROXY (and only when no transparent tier is active). This
        /// value is kept so stale `/etc/environment` entries from older
        /// releases pointing at it can be recognised and removed.
        #[arg(long, default_value = "7070")]
        proxy_port: u16,

        /// MCP gateway port
        #[arg(long, default_value = "7072")]
        mcp_port: u16,

        /// Install system proxy (PAC file + CA cert) on startup.
        /// Accepts `--auto-proxy=true` or `--auto-proxy=false` so
        /// deployment scripts can opt out. Default `true`. Bundled-
        /// rustls agents (Codex) require `false` to avoid routing
        /// through shield-proxy with a CA they'd reject.
        #[arg(long, default_value = "true", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set)]
        auto_proxy: bool,

        /// Disable the endpoint MITM supervisor. Use this when you run
        /// `agentum-gateway` separately (for example via `intercept.sh start`
        /// in a different shell, or via a sidecar service). Default: enabled
        /// on Linux (Shield runs `scripts/intercept.sh start` as a child),
        /// no-op on macOS/Windows (see REVIEW.md ISS-039).
        #[arg(long, default_value = "false")]
        no_intercept: bool,

        /// Path to `scripts/intercept.sh`. If unset, Shield auto-detects via
        /// `AGENTUM__INTERCEPT_SCRIPT` env var or sibling-of-launcher discovery.
        #[arg(long, env = "AGENTUM__INTERCEPT_SCRIPT")]
        intercept_script: Option<std::path::PathBuf>,

        /// Enforcement tier: "auto" | "ebpf" | "iptables". Linux only.
        /// `auto` picks Tier 2 (netfilter) with the agentum-shield-proxy
        /// data plane — shield-proxy cannot service Tier 1 — and the host's
        /// best tier with agentum-gateway (`AGENTUM_DATA_PLANE=gateway`).
        /// `ebpf` with shield-proxy is refused at startup.
        #[arg(long, default_value = "auto")]
        intercept_tier: String,

        /// How Shield behaves when peer security products are detected on
        /// the host (EDR like Falcon/SentinelOne, DLP like Zscaler/Netskope,
        /// peer BPF attaches, kernel lockdown, corporate HTTPS_PROXY):
        ///
        ///   strict     — refuse to attach if any non-Compatible peer
        ///                is present; safest for regulated environments
        ///   negotiated — default. Refuse only on blocks-install findings;
        ///                tolerate degrades-tier findings (proceed at the
        ///                lower tier). Suits most customers.
        ///   override   — attach regardless of findings. Break-glass only;
        ///                logs a prominent warning and still shows the
        ///                findings so operators know what they bypassed.
        #[arg(long, default_value = "negotiated", env = "AGENTUM__COEXISTENCE")]
        coexistence: String,

        /// Project this device enrols into. Bind the device to an endpoint
        /// project so it surfaces under that project in the dashboard. The
        /// owning workspace is resolved from the project unless
        /// `--workspace-id` is also given. Headless (omit both) keeps the
        /// legacy unattached-device behaviour.
        #[arg(long, env = "AGENTUM__PROJECT_ID")]
        project_id: Option<String>,

        /// Workspace that owns `--project-id` (optional; resolved from the
        /// project when omitted).
        #[arg(long, env = "AGENTUM__WORKSPACE_ID")]
        workspace_id: Option<String>,
    },

    /// R09: upgrade this engine in place to the version central's policy
    /// targets (or `--to`). Verifies central's signed target with the pinned
    /// publisher key and the bundle's SHA-256, swaps the files atomically,
    /// restarts without re-enrolling, and rolls back if the new engine is
    /// not healthy.
    Upgrade {
        /// Central URL (default: the one the running daemon uses).
        #[arg(long, env = "AGENTUM_GATEWAY")]
        gateway: Option<String>,
        /// Install this published version instead of the policy target.
        #[arg(long)]
        to: Option<String>,
        /// Reinstall even when not newer.
        #[arg(long)]
        force: bool,
        /// Only report whether an update is available.
        #[arg(long)]
        check: bool,
        /// Allow plain http:// (isolated labs only).
        #[arg(long)]
        insecure_http: bool,
    },

    /// Manage Tier 2 netfilter rules (nft or iptables-legacy) without
    /// running the full Shield daemon. Used by `scripts/intercept.sh`
    /// and in future by the systemd unit. Auto-detects the
    /// best backend via platform::netfilter::probe().
    Netfilter {
        #[command(subcommand)]
        action: NetfilterAction,
    },

    /// Discover which LLM API endpoints this host is currently talking
    /// to. Reads /proc/net/tcp + tcp6 for live outbound connections,
    /// reverse-resolves each remote, and highlights any that match
    /// the canonical LLM domain seed or the operator's
    /// AGENTUM__LLM_DOMAINS_EXTRA additions. Read-only, no root needed.
    ///
    /// Typical uses:
    ///   * pre-deployment audit — "what LLM providers is this host
    ///     already contacting before Shield is installed?"
    ///   * post-install verification — "do connections now go through
    ///     127.0.0.1:<proxy> or still direct?"
    ///   * coverage gap detection — "there's traffic to an LLM
    ///     hostname not in my configured domain list, add it."
    LlmDiscover {
        /// Shield proxy port. Used to mark loopback-bound connections
        /// as "via-proxy" in the report (post-install verification).
        /// Default matches the transparent-proxy tier default.
        #[arg(long, default_value = "7073")]
        proxy_port: u16,
    },

    /// Print the list of running endpoint processes whose
    /// outbound LLM traffic Shield cannot inspect today. For each
    /// uncovered flow shows pid, `/proc/<pid>/exe`, detected TLS
    /// library, the classifier's reason (one of `no_mitm_no_uprobe`,
    /// `bundled_rustls_no_uprobe`, `unknown_tls_library`,
    /// `uprobe_not_attached`, `sni_passthrough_policy`), and the
    /// remote IP:port.
    ///
    /// This is a read-only probe — does not alter netfilter, cgroup,
    /// or audit state. Pairs with `scripts/shield-diagnose.sh`
    /// which covers kernel-level attach state; this Rust
    /// subcommand covers the userspace "who is uncovered?" axis.
    ShieldDiagnose {},

    /// Print the argon2id PHC string for a plaintext API key. Used by
    /// provisioning scripts that need to INSERT a row into the
    /// `api_keys` table without depending on a host-side `argon2` CLI.
    /// Matches the server's default Argon2 params
    /// (`argon2::Argon2::default()`), so the resulting hash verifies
    /// against the middleware's `verify_db_api_key` path.
    HashApiKey {
        /// Plaintext API key to hash. Prefer piping via stdin (`--stdin`)
        /// to keep the value out of the process list.
        plaintext: Option<String>,

        /// Read the plaintext from stdin (trimmed) instead of the
        /// positional arg. Mutually exclusive.
        #[arg(long)]
        stdin: bool,
    },
}

#[derive(Subcommand)]
enum NetfilterAction {
    /// Install Shield's Tier 2 rules (REDIRECT TCP:443, DROP UDP:443)
    /// using the auto-detected best backend. Every rule is recorded
    /// in the state file so `uninstall` can roll back cleanly.
    Install {
        /// Local port the Shield gateway listens on. TCP:443 gets
        /// REDIRECTed here.
        #[arg(long, default_value = "7073")]
        proxy_port: u16,

        /// Scope rules to this UID. When omitted AND --cgroup-path is
        /// also omitted, rules become chain-wide inside our own
        /// AGENTUM_SHIELD / agentum_shield namespace.
        #[arg(long)]
        agent_uid: Option<u32>,

        /// Intercept every UID *except* this one. Use the UID that
        /// shield-proxy itself runs as (typically 0 under systemd) to
        /// cover every userland process while letting the proxy's own
        /// outbound LLM calls bypass to avoid a self-routing loop.
        /// Wins over --agent-uid when both are set.
        #[arg(long)]
        exclude_uid: Option<u32>,

        /// Scope rules to this cgroup-v2 path (e.g.
        /// `/sys/fs/cgroup/agentum`). Native nft can match cgroupv2
        /// by leaf name; iptables-legacy falls through to UID scope.
        #[arg(long)]
        cgroup_path: Option<std::path::PathBuf>,

        /// Also REDIRECT TCP to this `ip:port` (repeatable). Pass the
        /// corporate egress proxy endpoint(s) so apps that CONNECT through
        /// it are governed (R02). IPv6 as `[addr]:port`.
        #[arg(long = "redirect-dest")]
        redirect_dest: Vec<std::net::SocketAddr>,

        /// Override the auto-detected backend. `auto` is the default
        /// and respects `platform::netfilter::probe()`.
        #[arg(long, default_value = "auto")]
        backend: String,

        /// Where to persist the rollback journal. Must be writable by
        /// root; survives reboots so crash recovery can undo a partial
        /// install.
        #[arg(long, default_value = "/var/lib/agentum/shield-state.json")]
        state_file: std::path::PathBuf,
    },

    /// Remove Shield's Tier 2 rules. Reads the state file if present,
    /// otherwise falls back to a best-effort direct uninstall via the
    /// selected backend — so operators who lost the state file can
    /// still recover a clean host.
    Uninstall {
        #[arg(long, default_value = "auto")]
        backend: String,

        #[arg(long, default_value = "/var/lib/agentum/shield-state.json")]
        state_file: std::path::PathBuf,
    },

    /// Show which backend preflight would pick + what's currently
    /// installed (state file read + direct nft/iptables introspection).
    /// Read-only, no root required.
    Status,
}

#[derive(Subcommand)]
enum TemplateAction {
    /// Create a new template
    Create {
        name: String,
        #[arg(long)]
        purpose: Option<String>,
        #[arg(long)]
        tools: Option<String>,
        #[arg(long)]
        budget: Option<f64>,
    },
    /// List all templates
    List,
    /// Delete a template
    Delete { name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // Default filter must include the audit-endpoint target.
                // Its `target: "agentum::audit::endpoint"` namespace is not
                // covered by the crate-name filter, so chain pauses + ship
                // attempts are silenced unless this is explicit.
                "agentum_shield=info,agentum::audit::endpoint=info"
                    .parse()
                    .unwrap()
            }),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Run {
            gateway,
            name,
            purpose,
            api_key,
            heartbeat_interval_secs,
            proxy_port,
            vault_secret,
            budget,
            command,
        } => {
            run(
                gateway,
                name,
                purpose,
                api_key,
                heartbeat_interval_secs,
                proxy_port,
                vault_secret,
                budget,
                command,
            )
            .await
        }
        Commands::Launch {
            gateway,
            api_key,
            fan_out,
            tasks,
            budget,
            template,
            auto_pr,
            dashboard,
            proxy_port,
            command,
        } => {
            launch_parallel(
                gateway, api_key, fan_out, tasks, budget, template, auto_pr, dashboard, proxy_port,
                command,
            )
            .await
        }
        Commands::Review { branch } => review_diff(branch),
        Commands::Apply { branch } => apply_changes(branch),
        Commands::Discard { branch } => discard_changes(branch),
        Commands::Template { action } => handle_template(action),
        Commands::Dashboard {
            gateway,
            api_key,
            poll_interval_secs,
        } => dashboard(gateway, api_key, poll_interval_secs).await,
        Commands::Shield {
            token,
            gateway,
            api_key,
            proxy_port,
            mcp_port,
            auto_proxy,
            no_intercept,
            intercept_script,
            intercept_tier,
            coexistence,
            project_id,
            workspace_id,
        } => {
            let coex_mode = platform::coexistence::CoexistenceMode::from_str(&coexistence)
                .ok_or_else(|| anyhow::anyhow!(
                    "--coexistence must be one of: strict, negotiated, override (got '{coexistence}')"
                ))?;
            let (gateway, api_key) = register::resolve_enrol_cli(
                gateway.as_deref(),
                api_key.as_deref(),
                token.as_deref(),
            )?;
            shield::run_shield(shield::ShieldConfig {
                gateway,
                api_key,
                proxy_port,
                mcp_port,
                auto_proxy,
                supervise_intercept: !no_intercept,
                intercept_script,
                intercept_tier,
                coexistence: coex_mode,
                project_id,
                workspace_id,
            })
            .await
        }
        Commands::Upgrade {
            gateway,
            to,
            force,
            check,
            insecure_http,
        } => {
            shield::run_upgrade(shield::upgrade::UpgradeOpts {
                gateway,
                to,
                force,
                check_only: check,
                insecure_http,
            })
            .await
        }
        Commands::Netfilter { action } => run_netfilter(action).await,
        Commands::LlmDiscover { proxy_port } => {
            let conns = llm_discover::discover(proxy_port)?;
            print!("{}", llm_discover::render_report(&conns));
            Ok(())
        }
        Commands::ShieldDiagnose {} => run_shield_diagnose(),
        Commands::HashApiKey { plaintext, stdin } => run_hash_api_key(plaintext, stdin),
    }
}

/// Print the current uncovered-agent inventory. Read-only;
/// never writes to netfilter / cgroup / audit. The classifier is
/// built with the same covered-set the daemon uses at runtime:
///   * MITM extras from env/file (operator-configurable SNI set)
///   * Uprobe pid set is empty today (future-proof path; the uprobe
///     pipeline will register pids into it at runtime)
///   * Passthrough SNI set is empty at CLI scope (deploy-time state
///     not mirrored here yet — future work once the distributed
///     policy carries the `passthrough_snis` list alongside
///     `on_no_visibility`)
fn run_shield_diagnose() -> Result<()> {
    use std::collections::HashSet;
    use std::sync::Arc;

    use agentum_llm_domains::LlmDomainExtras;
    use agentum_shield::uncovered::{
        self as uncov, Classifier, CoveredSet, TlsLibraryCache, CACHE_TTL,
    };

    let covered = CoveredSet {
        uprobe_pids: HashSet::new(),
        mitm_extras: LlmDomainExtras::from_env_and_file(),
        passthrough_snis: HashSet::new(),
    };
    let classifier = Classifier::new(covered, Arc::new(TlsLibraryCache::new("/proc", CACHE_TTL)));
    let rows = uncov::diagnose_inventory(&classifier);
    print!("{}", uncov::render_inventory(&rows));
    Ok(())
}

/// Emit an argon2id PHC hash for a plaintext API key, using the same
/// defaults (`argon2::Argon2::default()`) the server uses to verify.
/// Prints the hash + a trailing newline to stdout; nothing else. Fails
/// loudly if both `--stdin` and a positional are given.
fn run_hash_api_key(plaintext: Option<String>, use_stdin: bool) -> Result<()> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;
    use std::io::Read;

    if use_stdin && plaintext.is_some() {
        anyhow::bail!("--stdin and a positional plaintext are mutually exclusive");
    }
    let raw = if use_stdin {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf.trim().to_string()
    } else {
        plaintext.ok_or_else(|| anyhow::anyhow!("pass a plaintext positional arg or --stdin"))?
    };
    if raw.is_empty() {
        anyhow::bail!("plaintext must not be empty");
    }

    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let phc = Argon2::default()
        .hash_password(raw.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hashing failed: {e}"))?
        .to_string();
    println!("{phc}");
    Ok(())
}

#[cfg(target_os = "linux")]
async fn run_netfilter(action: NetfilterAction) -> Result<()> {
    use crate::netfilter::{Backend, InstallConfig, IptablesLegacyBackend, NftBackend};
    use crate::shield_state::ShieldState;
    use platform::netfilter::{probe, NetfilterBackend};

    // Pick the backend — operator-supplied override honored, else
    // probe() decides.
    let pick = |override_str: &str| -> Result<Box<dyn Backend>> {
        let chosen = match override_str {
            "auto" => probe().recommended,
            "nft" => NetfilterBackend::NftNative,
            "iptables-legacy" => NetfilterBackend::IptablesLegacy,
            other => {
                anyhow::bail!("unknown --backend '{other}'. Valid: auto, nft, iptables-legacy")
            }
        };
        match chosen {
            NetfilterBackend::NftNative => Ok(Box::new(NftBackend) as Box<dyn Backend>),
            NetfilterBackend::IptablesLegacy => {
                Ok(Box::new(IptablesLegacyBackend) as Box<dyn Backend>)
            }
            NetfilterBackend::None => anyhow::bail!(
                "no netfilter backend available on this host — install `nftables` or `iptables`"
            ),
        }
    };

    match action {
        NetfilterAction::Install {
            proxy_port,
            agent_uid,
            exclude_uid,
            cgroup_path,
            redirect_dest,
            backend,
            state_file,
        } => {
            let backend = pick(&backend)?;
            let cfg = InstallConfig {
                proxy_port,
                agent_uid,
                exclude_uid,
                cgroup_path,
                redirect_dests: redirect_dest,
            };
            let mut state = ShieldState::load(&state_file)?;
            backend.install(&cfg, &mut state)?;
            info!(
                backend = backend.name(),
                state_file = %state_file.display(),
                "netfilter install complete"
            );
            Ok(())
        }
        NetfilterAction::Uninstall {
            backend,
            state_file,
        } => {
            // Prefer the state-file path (LIFO rollback records every
            // reversible step). Fall back to the backend's direct
            // uninstall when the state file is missing or empty — so
            // operators who lost the journal still get a clean host.
            //
            // R90: this is the EXPLICIT operator "remove governance"
            // action (`intercept.sh stop` by hand, `install-shield.sh
            // --uninstall`); the daemon no longer runs it on routine
            // stop/restart, and `intercept.sh start` no longer runs it
            // before re-installing. We only walk `Ephemeral` records here.
            // `Persistent` records (e.g. the `DeviceIdentity`) stay in the
            // journal; `agentum-shield uninstall --purge` wipes those.
            let state = ShieldState::load(&state_file).ok();
            match state {
                Some(mut s) if !s.actions.is_empty() => {
                    let outcomes = s.rollback_ephemeral();
                    let ok = outcomes.iter().filter(|o| o.ok).count();
                    let failed = outcomes.iter().filter(|o| !o.ok).count();
                    info!(
                        rolled_back = ok,
                        failed,
                        remaining = s.actions.len(),
                        "netfilter uninstall via state file (ephemeral records only)"
                    );
                    // Only clear the state file when nothing is left —
                    // persistent records mean enrollment artifacts are
                    // still on disk and the journal must outlive this
                    // call.
                    if failed == 0 && s.actions.is_empty() {
                        let _ = s.clear();
                    }
                    // R90: belt-and-braces — the rules may exist without a
                    // journal record (journal edited, rules installed by an
                    // older build). The direct uninstall only touches our
                    // own table / chain and tolerates absence.
                    if let Ok(b) = pick(&backend) {
                        if let Err(e) = b.uninstall() {
                            tracing::warn!(
                                backend = b.name(),
                                error = %e,
                                "direct netfilter uninstall failed"
                            );
                        }
                    }
                }
                _ => {
                    let b = pick(&backend)?;
                    b.uninstall()?;
                    info!(
                        backend = b.name(),
                        "netfilter uninstall (direct, no state file)"
                    );
                }
            }
            Ok(())
        }
        NetfilterAction::Status => {
            let p = probe();
            println!("preflight recommendation: {}", p.recommended.label());
            if let Some(v) = &p.nft_version {
                println!("  nft binary:       {v}");
            } else {
                println!("  nft binary:       not found");
            }
            match &p.iptables_flavor {
                Some(f) => println!("  iptables flavor:  {f}"),
                None => println!("  iptables binary:  not found"),
            }
            println!(
                "  nf_tables module: {}",
                if p.nf_tables_available {
                    "available"
                } else {
                    "absent"
                }
            );
            println!(
                "  xt_owner match:   {}",
                if p.xt_owner_available {
                    "available"
                } else {
                    "absent"
                }
            );
            println!(
                "  xt_cgroup match:  {}",
                if p.xt_cgroup_available {
                    "available"
                } else {
                    "absent"
                }
            );
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_netfilter(_action: NetfilterAction) -> Result<()> {
    anyhow::bail!(
        "`agentum-shield netfilter` runs on Linux only — Shield Tier 2 \
         requires netfilter (see REVIEW.md ISS-039 for macOS/Windows plans)"
    )
}

// reason: top-level `run` ties together every CLI flag for the foreground
// shield mode; bundling adds a struct without simplifying the call site (a
// single `match` arm in `main`).
#[allow(clippy::too_many_arguments)]
async fn run(
    gateway: String,
    name: String,
    purpose: String,
    api_key: String,
    heartbeat_interval_secs: u64,
    proxy_port: u16,
    vault_secrets: Vec<String>,
    budget: Option<f64>,
    command: Vec<String>,
) -> Result<()> {
    // 0. Check if Shield daemon is already running
    let proxy_port = if let Some(shield_info) = shield::detect_running_shield() {
        info!(
            proxy_port = shield_info.proxy_port,
            mcp_port = shield_info.mcp_port,
            "Shield daemon detected — using existing proxy"
        );
        shield_info.proxy_port
    } else {
        proxy_port
    };

    // 1. Enroll
    info!("Enrolling agent '{}' with gateway {}", name, gateway);
    let enrollment = register::enroll(&gateway, &api_key, &name, &purpose).await?;
    info!(agent_id = %enrollment.agent_id, session_id = %enrollment.session_id, "Enrolled successfully");

    // Create local audit buffer for connectivity-resilient audit
    let audit_buffer = Arc::new(audit_buffer::LocalAuditBuffer::new());

    // Emit enrollment audit event
    audit_buffer.append(audit_buffer::LocalAuditEvent::new(
        "device_enrolled",
        &enrollment.agent_id,
        &enrollment.session_id,
        "success",
    ));

    // 2. Wait for shield-proxy to publish its CA (single source of
    // truth — the proxy owns the MITM CA, the daemon only republishes it).
    info!("Waiting for shield-proxy CA at /var/lib/agentum/certs/ca.crt");
    let ca_paths = ca::wait_for_proxy_ca(Duration::from_secs(30)).await?;
    info!(ca = %ca_paths.ca_only.display(), bundle = %ca_paths.bundle.display(), "CA certificates published");

    // 3. Auto-configure MCP for detected agents
    let configurator = mcp_autoconfig::McpAutoConfigurator {
        gateway_mcp_url: format!(
            "http://127.0.0.1:{}/mcp",
            proxy_port.saturating_add(2) // MCP gateway is typically proxy_port + 2 (7072)
        ),
        session_jwt: enrollment.session_jwt.clone(),
    };
    for (agent_name, result) in configurator.configure_all_detected() {
        match result {
            Ok(path) => info!(agent = %agent_name, path = %path.display(), "MCP auto-configured"),
            Err(e) => tracing::warn!(agent = %agent_name, error = %e, "MCP auto-config failed"),
        }
    }

    // 3.5. Start embedded PDP (offline-capable Cedar enforcement)
    let embedded_pdp = Arc::new(pdp::EmbeddedPdp::new());
    info!("Embedded PDP initialized (deny-all until first policy sync)");
    let (policy_sync_handle, policy_sync_trigger) = pdp::start_policy_sync_loop(
        Arc::clone(&embedded_pdp.engine),
        gateway.clone(),
        api_key.clone(),
        // Launcher path: `api_key` is the operator / enrol key, not a device key.
        false,
        enrollment.agent_id.clone(),
        // PDPC-B3: tenant from the enrollment response (central does not always
        // send it yet — GR-04); when present + a service secret is configured,
        // the loop uses the service-principal HMAC, else the legacy operator path.
        enrollment.tenant_id.clone(),
        agentum_shield::resolve_service_secret_hex(),
        heartbeat_interval_secs, // sync cadence matches heartbeat
        // No signed puller on this launcher path — a fresh empty slot means
        // the unsigned poll text is always used (GR-06c falls back cleanly).
        agentum_shield::policy_puller::new_shared_signed_cedar(),
    );

    // Pre-launch authorization: check if PDP allows this agent to launch.
    // The PDP starts deny-all, so we allow a brief window for the first sync.
    // Wait up to 5 seconds for initial policy load before checking.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let launch_allowed = embedded_pdp.authorize(&enrollment.agent_id, "launch", &command.join(" "));
    if !launch_allowed {
        // Check if policy has loaded at all — deny-all (no policy) is treated as
        // "not yet configured" and allowed (fail-open for first launch), whereas
        // an explicit deny from a loaded policy blocks the launch.
        if embedded_pdp.current_policy_hash().is_some() {
            let msg = format!(
                "PDP denied launch for agent '{}' — policy forbids action 'launch'",
                enrollment.agent_id
            );
            tracing::error!("{}", msg);
            audit_buffer.append(audit_buffer::LocalAuditEvent {
                event_type: "policy_decision".into(),
                agent_id: enrollment.agent_id.clone(),
                session_id: enrollment.session_id.clone(),
                tool: String::new(),
                resource: command.join(" "),
                outcome: "deny".into(),
                detail: serde_json::json!({"action": "launch", "reason": "policy_deny"}),
                ts: chrono::Utc::now().to_rfc3339(),
            });
            // Flush audit before exit
            let _ = audit_buffer.flush_to_gateway(&gateway, &api_key).await;
            anyhow::bail!("{}", msg);
        }
        info!("PDP has no policy loaded yet — allowing launch (fail-open)");
    } else {
        info!("PDP authorized launch for agent '{}'", enrollment.agent_id);
        audit_buffer.append(audit_buffer::LocalAuditEvent {
            event_type: "policy_decision".into(),
            agent_id: enrollment.agent_id.clone(),
            session_id: enrollment.session_id.clone(),
            tool: String::new(),
            resource: command.join(" "),
            outcome: "allow".into(),
            detail: serde_json::json!({"action": "launch"}),
            ts: chrono::Utc::now().to_rfc3339(),
        });
    }

    // 4. Resolve vault secrets into agentum:// placeholders
    let vault_env =
        vault::resolve_vault_secrets(&gateway, &api_key, &enrollment.agent_id, &vault_secrets)
            .await?;

    // 5. Spawn child process
    let spawn_config = spawn::SpawnConfig {
        proxy_token: enrollment.proxy_token.clone(),
        gateway_host: "127.0.0.1".to_string(),
        gateway_port: proxy_port,
        ca_only_path: ca_paths.ca_only.clone(),
        ca_bundle_path: ca_paths.bundle.clone(),
        command: command.clone(),
        extra_env: vault_env,
    };

    info!(cmd = ?command, "Launching child process");
    let mut child_handle = spawn::launch_child(&spawn_config)?;
    let child_pid = child_handle.child.id().unwrap_or(0);
    info!(pid = child_pid, "Child process started");

    // Emit session_started audit event
    audit_buffer.append(audit_buffer::LocalAuditEvent {
        event_type: "session_started".into(),
        agent_id: enrollment.agent_id.clone(),
        session_id: enrollment.session_id.clone(),
        tool: String::new(),
        resource: command.join(" "),
        outcome: "started".into(),
        detail: serde_json::json!({"pid": child_pid, "command": &command}),
        ts: chrono::Utc::now().to_rfc3339(),
    });

    // 6. Start heartbeat loop
    let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
    let heartbeat_config = heartbeat::HeartbeatConfig {
        gateway: gateway.clone(),
        session_id: enrollment.session_id.clone(),
        api_key: api_key.clone(),
        api_key_file: None,
        interval: Duration::from_secs(heartbeat_interval_secs),
        launcher_pid: child_pid,
        policy_sync_trigger: Some(Arc::clone(&policy_sync_trigger)),
        // One-shot `run` sessions enrol afresh every start: no seq resume.
        seq_store: None,
    };

    let mut heartbeat_handle =
        tokio::spawn(heartbeat::heartbeat_loop(heartbeat_config, shutdown_rx));

    // Start cost tracking — polls the gateway for session cost data.
    // `budget` plumbed from the --budget CLI flag; when Some,
    // CostTracker flags the session as over-budget once cumulative spend
    // crosses the cap. The cost_poll loop logs the event; enforcement
    // (session kill) happens at the gateway via policy.
    let cost_tracker = Arc::new(cost::CostTracker::new(budget));
    let cost_for_poll = Arc::clone(&cost_tracker);
    let gw_for_cost = gateway.clone();
    let key_for_cost = api_key.clone();
    let session_for_cost = enrollment.session_id.clone();
    let mut cost_shutdown = shutdown_tx.subscribe();
    let _cost_poll_handle = tokio::spawn(async move {
        let client = reqwest::Client::new();
        let mut interval = tokio::time::interval(Duration::from_secs(heartbeat_interval_secs));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Ok(resp) = client
                        .get(format!("{}/api/v1/sessions/{}/cost", gw_for_cost, session_for_cost))
                        .header("X-Api-Key", &key_for_cost)
                        .send()
                        .await
                    {
                        if let Ok(body) = resp.json::<serde_json::Value>().await {
                            let input = body.get("input_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                            let output = body.get("output_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
                            if input > 0 || output > 0 {
                                // The cost endpoint already aggregates — reset and set the total
                                // by recording the delta since last poll.
                                let prev_input = cost_for_poll.snapshot().input_tokens;
                                let prev_output = cost_for_poll.snapshot().output_tokens;
                                let delta_in = input.saturating_sub(prev_input);
                                let delta_out = output.saturating_sub(prev_output);
                                if delta_in > 0 || delta_out > 0 {
                                    let model = body.get("model").and_then(|m| m.as_str()).unwrap_or("unknown");
                                    let was_over = cost_for_poll.is_budget_exceeded();
                                    cost_for_poll.record_usage(model, delta_in, delta_out);
                                    tracing::info!(cost = %cost_for_poll.display(), "Session cost updated");
                                    // First crossing of the budget line: warn once.
                                    // Gateway-side policy is expected to pick this up
                                    // via the session-cost endpoint and emit policy_deny.
                                    if !was_over && cost_for_poll.is_budget_exceeded() {
                                        tracing::warn!(
                                            cost = %cost_for_poll.display(),
                                            "Per-session budget exceeded (--budget cap reached)"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ = cost_shutdown.recv() => break,
            }
        }
    });

    // Start periodic audit flush (every heartbeat interval)
    let audit_for_flush = Arc::clone(&audit_buffer);
    let gw_for_flush = gateway.clone();
    let key_for_flush = api_key.clone();
    let flush_interval = Duration::from_secs(heartbeat_interval_secs);
    let mut flush_shutdown = shutdown_tx.subscribe();
    let _audit_flush_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(flush_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    match audit_for_flush.flush_to_gateway(&gw_for_flush, &key_for_flush).await {
                        Ok(n) if n > 0 => tracing::debug!(flushed = n, "audit buffer flushed"),
                        Err(e) => tracing::warn!(error = %e, "audit flush failed (will retry)"),
                        _ => {}
                    }
                }
                _ = flush_shutdown.recv() => break,
            }
        }
    });

    // 7. Wait for child exit, heartbeat fatal error, or PDP policy revocation.
    //
    // The select is inside a 'session loop so that a RotateToken heartbeat
    // directive can re-spawn the heartbeat without terminating the child
    // process. All other outcomes break out of the loop.
    let exit_code;
    let mut pdp_check_interval =
        tokio::time::interval(Duration::from_secs(heartbeat_interval_secs));
    pdp_check_interval.tick().await; // consume the immediate first tick

    // Retain config fields needed to re-spawn heartbeat on RotateToken.
    let hb_gateway = gateway.clone();
    let hb_session_id = enrollment.session_id.clone();
    let hb_api_key = api_key.clone();
    let hb_interval = Duration::from_secs(heartbeat_interval_secs);
    let hb_policy_trigger = Arc::clone(&policy_sync_trigger);

    'session: loop {
        tokio::select! {
            status = child_handle.child.wait() => {
                let status = status?;
                exit_code = status.code().unwrap_or(1);
                info!(code = exit_code, "Child process exited");
                // Emit session_ended audit event
                audit_buffer.append(audit_buffer::LocalAuditEvent {
                    event_type: "session_ended".into(),
                    agent_id: enrollment.agent_id.clone(),
                    session_id: enrollment.session_id.clone(),
                    tool: String::new(),
                    resource: String::new(),
                    outcome: format!("exit_code_{}", exit_code),
                    detail: serde_json::json!({"exit_code": exit_code}),
                    ts: chrono::Utc::now().to_rfc3339(),
                });
                // Signal heartbeat to send final beat and stop
                let _ = shutdown_tx.send(());
                // Wait for heartbeat to finish (with timeout)
                let _ = tokio::time::timeout(Duration::from_secs(5), async move {
                    let _ = heartbeat_handle.await;
                }).await;
                break 'session;
            }
            heartbeat_result = &mut heartbeat_handle => {
                match heartbeat_result {
                    Ok(Ok(heartbeat::HeartbeatDirective::Terminate)) => {
                        tracing::warn!("Heartbeat requested termination — killing child");
                        terminate_child(&mut child_handle.child).await;
                        exit_code = 137; // SIGKILL convention
                        audit_buffer.append(audit_buffer::LocalAuditEvent {
                            event_type: "session_ended".into(),
                            agent_id: enrollment.agent_id.clone(),
                            session_id: enrollment.session_id.clone(),
                            tool: String::new(),
                            resource: String::new(),
                            outcome: "terminated_by_heartbeat".into(),
                            detail: serde_json::json!({"exit_code": exit_code}),
                            ts: chrono::Utc::now().to_rfc3339(),
                        });
                        break 'session;
                    }
                    Ok(Ok(heartbeat::HeartbeatDirective::RotateToken)) => {
                        // Non-fatal: re-spawn the heartbeat loop without touching the child.
                        // The gateway wants us to refresh our proxy token on the next enroll
                        // or heartbeat cycle. We simply restart the heartbeat task so it
                        // re-connects with a fresh HTTP client; token rotation itself is
                        // handled server-side via the next heartbeat response.
                        tracing::info!("Heartbeat directive: RotateToken — re-spawning heartbeat loop");
                        let new_config = heartbeat::HeartbeatConfig {
                            gateway: hb_gateway.clone(),
                            session_id: hb_session_id.clone(),
                            api_key: hb_api_key.clone(),
                            api_key_file: None,
                            interval: hb_interval,
                            launcher_pid: child_pid,
                            policy_sync_trigger: Some(Arc::clone(&hb_policy_trigger)),
                            seq_store: None,
                        };
                        heartbeat_handle = tokio::spawn(heartbeat::heartbeat_loop(
                            new_config,
                            shutdown_tx.subscribe(),
                        ));
                        continue 'session;
                    }
                    Ok(Ok(heartbeat::HeartbeatDirective::Pause)) => {
                        // Gateway asked us to pause; log and wait — the heartbeat loop
                        // already returned, so just re-spawn it and it will resume on the
                        // next server response that sends "resume".
                        tracing::warn!("Heartbeat directive: Pause — re-spawning heartbeat loop");
                        let new_config = heartbeat::HeartbeatConfig {
                            gateway: hb_gateway.clone(),
                            session_id: hb_session_id.clone(),
                            api_key: hb_api_key.clone(),
                            api_key_file: None,
                            interval: hb_interval,
                            launcher_pid: child_pid,
                            policy_sync_trigger: Some(Arc::clone(&hb_policy_trigger)),
                            seq_store: None,
                        };
                        heartbeat_handle = tokio::spawn(heartbeat::heartbeat_loop(
                            new_config,
                            shutdown_tx.subscribe(),
                        ));
                        continue 'session;
                    }
                    Ok(Err(_)) | Err(_) => {
                        tracing::error!("Heartbeat loop ended unexpectedly — killing child");
                        terminate_child(&mut child_handle.child).await;
                        exit_code = 1;
                        audit_buffer.append(audit_buffer::LocalAuditEvent {
                            event_type: "session_ended".into(),
                            agent_id: enrollment.agent_id.clone(),
                            session_id: enrollment.session_id.clone(),
                            tool: String::new(),
                            resource: String::new(),
                            outcome: "heartbeat_error".into(),
                            detail: serde_json::json!({"exit_code": exit_code}),
                            ts: chrono::Utc::now().to_rfc3339(),
                        });
                        break 'session;
                    }
                }
            }
            // Periodic PDP authorization re-check: if policy changes mid-session
            // to deny the running agent, terminate the child process.
            _ = async {
                loop {
                    pdp_check_interval.tick().await;
                    // Only enforce if a policy is actually loaded (deny-all = no policy yet).
                    if embedded_pdp.current_policy_hash().is_none() {
                        continue;
                    }
                    if !embedded_pdp.authorize(&enrollment.agent_id, "session.continue", "runtime") {
                        tracing::warn!("PDP revoked authorization for agent '{}' — terminating", enrollment.agent_id);
                        audit_buffer.append(audit_buffer::LocalAuditEvent {
                            event_type: "policy_decision".into(),
                            agent_id: enrollment.agent_id.clone(),
                            session_id: enrollment.session_id.clone(),
                            tool: String::new(),
                            resource: "runtime".into(),
                            outcome: "deny".into(),
                            detail: serde_json::json!({"action": "session.continue", "reason": "policy_revocation"}),
                            ts: chrono::Utc::now().to_rfc3339(),
                        });
                        break;
                    }
                }
            } => {
                terminate_child(&mut child_handle.child).await;
                exit_code = 138; // Policy revocation exit code
                audit_buffer.append(audit_buffer::LocalAuditEvent {
                    event_type: "session_ended".into(),
                    agent_id: enrollment.agent_id.clone(),
                    session_id: enrollment.session_id.clone(),
                    tool: String::new(),
                    resource: String::new(),
                    outcome: "policy_revocation".into(),
                    detail: serde_json::json!({"exit_code": exit_code, "reason": "PDP denied session.continue"}),
                    ts: chrono::Utc::now().to_rfc3339(),
                });
                let _ = shutdown_tx.send(());
                break 'session;
            }
        }
    }
    policy_sync_handle.abort();

    // Final audit flush before exit
    match audit_buffer.flush_to_gateway(&gateway, &api_key).await {
        Ok(n) => info!(flushed = n, "final audit flush complete"),
        Err(e) => tracing::warn!(error = %e, "final audit flush failed"),
    }

    info!(code = exit_code, "Launcher exiting");
    std::process::exit(exit_code);
}

fn handle_template(action: TemplateAction) -> Result<()> {
    match action {
        TemplateAction::Create {
            name,
            purpose,
            tools,
            budget,
        } => {
            let tmpl = templates::AgentTemplate {
                name: name.clone(),
                purpose: purpose.unwrap_or_else(|| format!("{name} agent")),
                tools: tools
                    .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                    .unwrap_or_default(),
                budget_usd: budget,
                vault_secrets: vec![],
            };
            let path = templates::save(&tmpl)?;
            println!("Template '{}' saved to {}", name, path.display());
            Ok(())
        }
        TemplateAction::List => {
            let tmpls = templates::list()?;
            if tmpls.is_empty() {
                println!(
                    "No templates found. Create one with: agentum-shield template create <name>"
                );
            } else {
                for t in &tmpls {
                    let budget = t
                        .budget_usd
                        .map(|b| format!(" (${b:.2})"))
                        .unwrap_or_default();
                    println!("  {} -- {}{}", t.name, t.purpose, budget);
                }
            }
            Ok(())
        }
        TemplateAction::Delete { name } => {
            templates::delete(&name)?;
            println!("Template '{}' deleted", name);
            Ok(())
        }
    }
}

/// List all `agentum/*` branches created by `launch --fan-out`.
fn list_agentum_branches() -> Vec<String> {
    let output = std::process::Command::new("git")
        .args(["branch", "--list", "agentum/*"])
        .output()
        .ok();
    match output {
        Some(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim().trim_start_matches("* ").to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        _ => vec![],
    }
}

fn review_diff(branch: Option<String>) -> Result<()> {
    match branch {
        Some(b) => {
            // Review a specific branch
            println!("Diff for branch {}:", b);
            let _ = std::process::Command::new("git")
                .args(["diff", "HEAD", &b, "--stat"])
                .status()?;
            println!();
            let _ = std::process::Command::new("git")
                .args(["diff", "HEAD", &b])
                .status()?;
        }
        None => {
            // List all agentum branches with diffs
            let branches = list_agentum_branches();
            if branches.is_empty() {
                println!("No agentum worktree branches found.");
                println!("Run `agentum-shield launch --fan-out --tasks ...` first.");
                return Ok(());
            }
            println!("Agentum worktree branches ({}):\n", branches.len());
            for branch in &branches {
                println!("  {} :", branch);
                let output = std::process::Command::new("git")
                    .args(["diff", "HEAD", branch, "--stat"])
                    .output()?;
                let stat = String::from_utf8_lossy(&output.stdout);
                if stat.trim().is_empty() {
                    println!("    (no changes)");
                } else {
                    for line in stat.lines() {
                        println!("    {line}");
                    }
                }
                println!();
            }
            println!("To review a specific branch:");
            println!("  agentum-shield review --branch <branch-name>");
            println!("To apply:");
            println!("  agentum-shield apply --branch <branch-name>");
        }
    }
    Ok(())
}

fn apply_changes(branch: Option<String>) -> Result<()> {
    let branch = match branch {
        Some(b) => b,
        None => {
            let branches = list_agentum_branches();
            if branches.is_empty() {
                anyhow::bail!("No agentum branches found. Run `launch --fan-out` first.");
            }
            if branches.len() == 1 {
                println!("Auto-selecting only branch: {}", branches[0]);
                branches[0].clone()
            } else {
                println!("Multiple agentum branches found. Specify one with --branch:");
                for b in &branches {
                    println!("  agentum-shield apply --branch {b}");
                }
                return Ok(());
            }
        }
    };

    let output = std::process::Command::new("git")
        .args([
            "merge",
            &branch,
            "--no-ff",
            "-m",
            &format!("agentum: apply {branch}"),
        ])
        .status()?;
    if !output.success() {
        anyhow::bail!("git merge failed for {branch}");
    }
    println!("Changes from {} applied successfully", branch);

    // Clean up the branch after successful merge
    let _ = std::process::Command::new("git")
        .args(["branch", "-d", &branch])
        .output();

    // Clean up any associated worktree
    let worktree_dir = format!(
        ".agentum-worktree-{}",
        branch.strip_prefix("agentum/").unwrap_or(&branch)
    );
    if std::path::Path::new(&worktree_dir).exists() {
        let _ = std::process::Command::new("git")
            .args(["worktree", "remove", "--force", &worktree_dir])
            .output();
    }

    Ok(())
}

fn discard_changes(branch: Option<String>) -> Result<()> {
    let branch = match branch {
        Some(b) => b,
        None => {
            let branches = list_agentum_branches();
            if branches.is_empty() {
                println!("No agentum branches to discard.");
                return Ok(());
            }
            if branches.len() == 1 {
                println!("Discarding only branch: {}", branches[0]);
                branches[0].clone()
            } else {
                println!("Multiple agentum branches found. Specify one with --branch:");
                for b in &branches {
                    println!("  agentum-shield discard --branch {b}");
                }
                println!("\nTo discard ALL:");
                println!(
                    "  for b in {}; do agentum-shield discard --branch $b; done",
                    branches.join(" ")
                );
                return Ok(());
            }
        }
    };

    // Remove associated worktree first
    let worktree_dir = format!(
        ".agentum-worktree-{}",
        branch.strip_prefix("agentum/").unwrap_or(&branch)
    );
    if std::path::Path::new(&worktree_dir).exists() {
        let _ = std::process::Command::new("git")
            .args(["worktree", "remove", "--force", &worktree_dir])
            .output();
    }

    // Delete the branch
    let output = std::process::Command::new("git")
        .args(["branch", "-D", &branch])
        .output()?;
    if output.status.success() {
        println!("Branch {} and worktree discarded", branch);
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        println!("Branch deletion failed: {}", stderr.trim());
    }

    Ok(())
}

/// Standalone `agentum dashboard` populates the agent list via
/// the control-plane `/api/v1/sessions?status=active` endpoint when a gateway
/// and API key are supplied. Previously the subcommand always rendered an
/// empty list because the `SharedAgentList` was only ever populated by
/// `Launch`'s in-process orchestrator.
async fn dashboard(
    gateway: Option<String>,
    api_key: Option<String>,
    poll_interval_secs: u64,
) -> Result<()> {
    let agents = tui::SharedAgentList::default();

    match (gateway, api_key) {
        (Some(gw), Some(key)) => {
            let interval_secs = poll_interval_secs.max(1);
            info!(
                gateway = %gw,
                interval_secs,
                "Dashboard polling active sessions from gateway"
            );
            let agents_for_poll = Arc::clone(&agents);
            tokio::spawn(poll_active_sessions(
                gw,
                key,
                interval_secs,
                agents_for_poll,
            ));
        }
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!(
                "--gateway and --api-key must be provided together (or neither). \
                 Set both, or omit both to start an empty dashboard."
            );
        }
        (None, None) => {
            info!(
                "Dashboard starting with empty list. Pass --gateway + --api-key \
                 (or AGENTUM_GATEWAY + AGENTUM_API_KEY) to poll active sessions, \
                 or run `agentum launch --dashboard ...` for a self-contained run."
            );
        }
    }

    // `run_dashboard` blocks on crossterm terminal events, so move it off the
    // async runtime onto a blocking thread. JoinError is not part of the
    // dashboard's own failure mode, so collapse it into anyhow.
    tokio::task::spawn_blocking(move || tui::run_dashboard(agents))
        .await
        .map_err(|e| anyhow::anyhow!("dashboard blocking task panicked: {e}"))?
}

/// Background loop: poll the gateway for active sessions every N seconds and
/// rebuild the shared `AgentStatus` list. Runs until the process exits.
async fn poll_active_sessions(
    gateway: String,
    api_key: String,
    interval_secs: u64,
    agents: tui::SharedAgentList,
) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "dashboard: reqwest client build failed, polling disabled");
            return;
        }
    };
    let url = format!(
        "{}/api/v1/sessions?status=active&limit=500",
        gateway.trim_end_matches('/')
    );
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    loop {
        ticker.tick().await;
        let resp = match client.get(&url).header("X-API-Key", &api_key).send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!(error = %e, "dashboard: session poll request failed");
                continue;
            }
        };
        if !resp.status().is_success() {
            tracing::debug!(status = %resp.status(), "dashboard: session poll non-2xx");
            continue;
        }
        let body: serde_json::Value = match resp.json().await {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(error = %e, "dashboard: session poll JSON parse failed");
                continue;
            }
        };

        let sessions = body
            .get("sessions")
            .and_then(|s| s.as_array())
            .cloned()
            .unwrap_or_default();
        let now = chrono::Utc::now();
        let new_list: Vec<tui::AgentStatus> = sessions
            .iter()
            .map(|s| {
                let agent_id = s
                    .get("agent_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let request_count = s.get("request_count").and_then(|v| v.as_i64()).unwrap_or(0);
                let started_at = s.get("started_at").and_then(|v| v.as_str()).unwrap_or("");
                let elapsed_secs = chrono::DateTime::parse_from_rfc3339(started_at)
                    .ok()
                    .map(|d| (now - d.with_timezone(&chrono::Utc)).num_seconds().max(0) as u64)
                    .unwrap_or(0);
                tui::AgentStatus {
                    name: agent_id,
                    task: format!("{request_count} requests"),
                    status: tui::AgentState::Working,
                    // Session-cost requires a per-session `/cost` roundtrip
                    // per agent; deferred to a follow-up to keep the poll loop
                    // to one HTTP call per tick.
                    cost_usd: 0.0,
                    files_changed: 0,
                    elapsed_secs,
                }
            })
            .collect();

        match agents.lock() {
            Ok(mut guard) => *guard = new_list,
            Err(poisoned) => {
                // Mutex poisoning implies a panic inside the TUI render path;
                // swap in the new list anyway — continuing to render stale
                // data would be worse.
                *poisoned.into_inner() = new_list;
            }
        }
    }
}

// reason: `launch_parallel` mirrors the CLI flag set for the parallel-launch
// subcommand; bundling adds a struct without simplifying the single call site.
#[allow(clippy::too_many_arguments)]
async fn launch_parallel(
    gateway: String,
    api_key: String,
    fan_out: usize,
    tasks: String,
    budget: Option<f64>,
    template_name: Option<String>,
    auto_pr: bool,
    show_dashboard: bool,
    proxy_port: u16,
    command: Vec<String>,
) -> Result<()> {
    if fan_out == 0 {
        anyhow::bail!("--fan-out must be >= 1 (got 0)");
    }

    let base_tasks: Vec<String> = tasks
        .split(',')
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect();

    if base_tasks.is_empty() {
        anyhow::bail!("No tasks specified. Use --tasks 'task1, task2, ...'");
    }

    // `--fan-out N` duplicates each task N times so the same task runs
    // on N independent worktrees in parallel. This is the intended semantic for
    // consensus / racing / A-B model comparisons. `N=1` (the default) preserves
    // the behavior of exactly `len(tasks)` agents.
    let task_list: Vec<String> = base_tasks
        .iter()
        .flat_map(|t| std::iter::repeat_n(t.clone(), fan_out))
        .collect();

    if fan_out > 1 {
        info!(
            base_tasks = base_tasks.len(),
            fan_out,
            total_agents = task_list.len(),
            "Fan-out expansion: each task runs in {} parallel worktrees",
            fan_out,
        );
    }

    if command.is_empty() {
        anyhow::bail!("No command specified");
    }

    // Load template if specified
    let _template = if let Some(ref name) = template_name {
        Some(templates::load(name)?)
    } else {
        None
    };

    let cost_tracker = Arc::new(cost::CostTracker::new(budget));

    // Create shared audit buffer for all parallel agents
    let audit_buffer = Arc::new(audit_buffer::LocalAuditBuffer::new());
    let parallel_session_id = format!("parallel-{}", chrono::Utc::now().timestamp_millis());

    // Embedded PDP for offline-capable Cedar enforcement across all parallel agents.
    // Shared PDP uses the orchestrator identity — individual agent authorization
    // checks pass each agent's enrolled agent_id.
    let embedded_pdp = Arc::new(pdp::EmbeddedPdp::new());
    info!("Parallel PDP initialized (deny-all until first policy sync)");
    let (policy_sync_handle, _policy_sync_trigger) = pdp::start_policy_sync_loop(
        Arc::clone(&embedded_pdp.engine),
        gateway.clone(),
        api_key.clone(),
        false,
        "parallel-orchestrator".to_string(),
        // PDPC-B3: the parallel-orchestrator path has no enrolled tenant in
        // scope, so it stays on the legacy operator credential (central
        // dual-accept). `None` tenant forces the legacy path regardless of a
        // configured service secret.
        None,
        None,
        30, // sync every 30s — matches the audit flush interval
        // No signed puller on this launcher path (see above).
        agentum_shield::policy_puller::new_shared_signed_cedar(),
    );

    // Allow initial policy sync before we start spawning agents.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Emit parallel session start event
    audit_buffer.append(audit_buffer::LocalAuditEvent {
        event_type: "parallel_session_started".into(),
        agent_id: "parallel-orchestrator".into(),
        session_id: parallel_session_id.clone(),
        tool: String::new(),
        resource: tasks.clone(),
        outcome: "started".into(),
        detail: serde_json::json!({"task_count": task_list.len(), "command": &command}),
        ts: chrono::Utc::now().to_rfc3339(),
    });

    // Start periodic audit flush
    let flush_buffer = Arc::clone(&audit_buffer);
    let flush_gw = gateway.clone();
    let flush_key = api_key.clone();
    let flush_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            match flush_buffer.flush_to_gateway(&flush_gw, &flush_key).await {
                Ok(n) if n > 0 => tracing::debug!(flushed = n, "parallel audit flush"),
                Err(e) => tracing::warn!(error = %e, "parallel audit flush failed"),
                _ => {}
            }
        }
    });

    // Shared agent status list for TUI dashboard
    let agent_list: tui::SharedAgentList = Arc::new(std::sync::Mutex::new(Vec::new()));

    // Start TUI dashboard in a background thread if requested.
    // The TUI takes over the terminal (alternate screen + raw mode), so agent
    // stdout is piped to /dev/null when the dashboard is active.
    let tui_handle = if show_dashboard {
        let agents_for_tui = Arc::clone(&agent_list);
        Some(std::thread::spawn(move || {
            let _ = tui::run_dashboard(agents_for_tui);
        }))
    } else {
        None
    };

    // Publish proxy-owned CA into the agent env (single source of truth)
    let ca_paths = ca::wait_for_proxy_ca(Duration::from_secs(30)).await?;

    // Detect the base directory for worktrees (current repo root)
    let base_dir = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| ".".to_string());

    info!(
        tasks = task_list.len(),
        base_dir = %base_dir,
        "Launching parallel agents with isolated git worktrees"
    );

    // Create worktrees and spawn agents
    struct TaskResult {
        task: String,
        worktree: worktree::AgentWorktree,
        exit_code: i32,
    }

    let start_time = std::time::Instant::now();
    let mut handles: Vec<tokio::task::JoinHandle<Result<TaskResult>>> = Vec::new();

    for (idx, task_desc) in task_list.iter().enumerate() {
        let task_str = task_desc.to_string();
        let base = base_dir.clone();
        let cmd = command.clone();
        let agents = Arc::clone(&agent_list);
        let use_dashboard = show_dashboard;
        let shared_cost = Arc::clone(&cost_tracker);
        // Per-agent cost tracker for TUI display — each agent's cost is tracked
        // independently so the dashboard shows accurate per-agent cost, not the
        // cumulative total. The shared tracker is used for budget enforcement only.
        let per_agent_cost = Arc::new(cost::CostTracker::new(None));
        let agent_gw = gateway.clone();
        let agent_key = api_key.clone();
        let agent_ca_bundle = ca_paths.bundle.clone();
        let agent_ca_only = ca_paths.ca_only.clone();
        let agent_proxy_port = proxy_port;

        // Register the agent in the TUI before spawning
        {
            let mut list = agents.lock().unwrap();
            list.push(tui::AgentStatus {
                name: format!("agent-{}", idx + 1),
                task: task_str.clone(),
                status: tui::AgentState::Working,
                cost_usd: 0.0,
                files_changed: 0,
                elapsed_secs: 0,
            });
        }

        let agent_audit = Arc::clone(&audit_buffer);
        let agent_session = parallel_session_id.clone();
        let agent_pdp = Arc::clone(&embedded_pdp);

        let handle = tokio::spawn(async move {
            let agent_idx = idx;
            let agent_name = format!("agent-{}", idx + 1);

            // 0. Enroll this agent with the gateway to get a session + proxy token
            let enrollment = register::enroll(
                &agent_gw,
                &agent_key,
                &agent_name,
                &format!("parallel task: {}", task_str),
            )
            .await?;
            let session_id = enrollment.session_id.clone();

            // 0.5. PDP pre-launch authorization check
            let launch_allowed = agent_pdp.authorize(&enrollment.agent_id, "launch", &task_str);
            if !launch_allowed {
                if agent_pdp.current_policy_hash().is_some() {
                    // Explicit deny from a loaded policy — block this agent
                    let msg = format!(
                        "PDP denied launch for agent '{}' — policy forbids action 'launch' on task '{}'",
                        enrollment.agent_id, task_str,
                    );
                    tracing::error!("{}", msg);
                    agent_audit.append(audit_buffer::LocalAuditEvent {
                        event_type: "policy_decision".into(),
                        agent_id: agent_name.clone(),
                        session_id: agent_session.clone(),
                        tool: String::new(),
                        resource: task_str.clone(),
                        outcome: "deny".into(),
                        detail: serde_json::json!({"action": "launch", "reason": "policy_deny"}),
                        ts: chrono::Utc::now().to_rfc3339(),
                    });
                    // Update TUI to show failure
                    {
                        let mut list = agents.lock().unwrap();
                        if let Some(entry) = list.get_mut(agent_idx) {
                            entry.status = tui::AgentState::Failed;
                        }
                    }
                    anyhow::bail!("{}", msg);
                }
                info!(agent = %agent_name, "PDP has no policy loaded yet — allowing launch (fail-open)");
            } else {
                info!(agent = %agent_name, "PDP authorized launch");
                agent_audit.append(audit_buffer::LocalAuditEvent {
                    event_type: "policy_decision".into(),
                    agent_id: agent_name.clone(),
                    session_id: agent_session.clone(),
                    tool: String::new(),
                    resource: task_str.clone(),
                    outcome: "allow".into(),
                    detail: serde_json::json!({"action": "launch"}),
                    ts: chrono::Utc::now().to_rfc3339(),
                });
            }

            // Build proxy URL for this agent's traffic
            let proxy_url = format!(
                "http://{}:x@127.0.0.1:{}",
                enrollment.proxy_token, agent_proxy_port,
            );
            let bundle_str = agent_ca_bundle.to_string_lossy().to_string();
            let ca_only_str = agent_ca_only.to_string_lossy().to_string();

            // 1. Create an isolated git worktree for this task
            let wt = worktree::AgentWorktree::create(&task_str, &base)
                .with_context(|| format!("failed to create worktree for task '{task_str}'"))?;

            info!(
                task = %task_str,
                branch = %wt.branch_name,
                path = %wt.worktree_path.display(),
                "Worktree created"
            );

            // 2. Spawn the agent command inside the worktree directory
            // When TUI is active, suppress agent stdout (TUI owns the terminal)
            let stdout_cfg = if use_dashboard {
                std::process::Stdio::null()
            } else {
                std::process::Stdio::inherit()
            };
            let stderr_cfg = if use_dashboard {
                std::process::Stdio::null()
            } else {
                std::process::Stdio::inherit()
            };

            let mut child = tokio::process::Command::new(&cmd[0])
                .args(&cmd[1..])
                .current_dir(&wt.worktree_path)
                .stdin(std::process::Stdio::null())
                .stdout(stdout_cfg)
                .stderr(stderr_cfg)
                // Proxy env vars — agent traffic goes through gateway for cost tracking
                .env("HTTPS_PROXY", &proxy_url)
                .env("HTTP_PROXY", &proxy_url)
                .env("https_proxy", &proxy_url)
                .env("http_proxy", &proxy_url)
                .env("SSL_CERT_FILE", &bundle_str)
                .env("REQUESTS_CA_BUNDLE", &bundle_str)
                .env("CURL_CA_BUNDLE", &bundle_str)
                .env("HTTPX_CA_BUNDLE", &bundle_str)
                .env("NODE_EXTRA_CA_CERTS", &ca_only_str)
                .spawn()
                .with_context(|| format!("failed to spawn agent for task '{task_str}'"))?;

            // Emit agent_started audit event
            agent_audit.append(audit_buffer::LocalAuditEvent {
                event_type: "agent_started".into(),
                agent_id: agent_name.clone(),
                session_id: agent_session.clone(),
                tool: String::new(),
                resource: task_str.clone(),
                outcome: "started".into(),
                detail: serde_json::json!({
                    "pid": child.id().unwrap_or(0),
                    "branch": &wt.branch_name,
                    "worktree": wt.worktree_path.display().to_string(),
                }),
                ts: chrono::Utc::now().to_rfc3339(),
            });

            // 3. Update elapsed time periodically while waiting
            let agents_for_elapsed = Arc::clone(&agents);
            let elapsed_start = std::time::Instant::now();
            let elapsed_handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    let secs = elapsed_start.elapsed().as_secs();
                    let mut list = agents_for_elapsed.lock().unwrap();
                    if let Some(entry) = list.get_mut(agent_idx) {
                        entry.elapsed_secs = secs;
                    }
                }
            });

            // 3b. Poll gateway cost endpoint for this agent's session
            let cost_agents = Arc::clone(&agents);
            let cost_session = session_id.clone();
            let cost_gw = agent_gw.clone();
            let cost_key = agent_key.clone();
            let cost_display = Arc::clone(&per_agent_cost);
            let cost_budget = Arc::clone(&shared_cost);
            let cost_handle = tokio::spawn(async move {
                let client = reqwest::Client::new();
                let mut interval = tokio::time::interval(Duration::from_secs(10));
                loop {
                    interval.tick().await;
                    if let Ok(resp) = client
                        .get(format!("{}/api/v1/sessions/{}/cost", cost_gw, cost_session))
                        .header("X-Api-Key", &cost_key)
                        .send()
                        .await
                    {
                        if let Ok(body) = resp.json::<serde_json::Value>().await {
                            let input = body
                                .get("input_tokens")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            let output = body
                                .get("output_tokens")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0);
                            if input > 0 || output > 0 {
                                let model = body
                                    .get("model")
                                    .and_then(|m| m.as_str())
                                    .unwrap_or("unknown");
                                // The cost endpoint returns cumulative session totals.
                                // Compute the delta since our last poll to avoid N×counting
                                // when record_usage() accumulates via fetch_add.
                                // Use the per-agent tracker (cost_display) as the reference
                                // since cost_budget is shared across all parallel agents.
                                let prev = cost_display.snapshot();
                                let delta_in = input.saturating_sub(prev.input_tokens);
                                let delta_out = output.saturating_sub(prev.output_tokens);
                                if delta_in > 0 || delta_out > 0 {
                                    // Record to shared tracker for budget enforcement
                                    cost_budget.record_usage(model, delta_in, delta_out);
                                    // Record to per-agent tracker for accurate TUI display
                                    cost_display.record_usage(model, delta_in, delta_out);
                                    let snap = cost_display.snapshot();
                                    let mut list = cost_agents.lock().unwrap();
                                    if let Some(entry) = list.get_mut(agent_idx) {
                                        entry.cost_usd = snap.total_usd;
                                    }
                                }
                            }
                        }
                    }
                }
            });

            // 4. Wait for the agent to finish, with periodic PDP re-checks.
            // If policy changes mid-session to deny this agent, terminate it.
            let mut pdp_check_interval = tokio::time::interval(Duration::from_secs(30));
            let exit_code;
            loop {
                tokio::select! {
                    status_result = child.wait() => {
                        let status = status_result?;
                        exit_code = status.code().unwrap_or(1);
                        break;
                    }
                    _ = pdp_check_interval.tick() => {
                        // Only enforce if a policy is actually loaded.
                        if agent_pdp.current_policy_hash().is_none() {
                            continue;
                        }
                        if !agent_pdp.authorize(&enrollment.agent_id, "session.continue", "runtime") {
                            tracing::warn!(
                                agent = %agent_name,
                                "PDP revoked authorization — terminating agent"
                            );
                            agent_audit.append(audit_buffer::LocalAuditEvent {
                                event_type: "policy_decision".into(),
                                agent_id: agent_name.clone(),
                                session_id: agent_session.clone(),
                                tool: String::new(),
                                resource: "runtime".into(),
                                outcome: "deny".into(),
                                detail: serde_json::json!({
                                    "action": "session.continue",
                                    "reason": "policy_revocation"
                                }),
                                ts: chrono::Utc::now().to_rfc3339(),
                            });
                            terminate_child(&mut child).await;
                            exit_code = 138; // Policy revocation exit code
                            break;
                        }
                    }
                }
            }

            // Stop timers
            elapsed_handle.abort();
            cost_handle.abort();

            // 5. Count changed files in the worktree
            let files_changed = std::process::Command::new("git")
                .args(["diff", "--name-only", "HEAD"])
                .current_dir(&wt.worktree_path)
                .output()
                .ok()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .filter(|l| !l.is_empty())
                        .count() as u32
                })
                .unwrap_or(0);

            // 6. Update TUI status
            {
                let mut list = agents.lock().unwrap();
                if let Some(entry) = list.get_mut(agent_idx) {
                    entry.status = if exit_code == 0 {
                        tui::AgentState::Done
                    } else {
                        tui::AgentState::Failed
                    };
                    entry.elapsed_secs = elapsed_start.elapsed().as_secs();
                    entry.files_changed = files_changed;
                }
            }

            // Emit agent_ended audit event
            agent_audit.append(audit_buffer::LocalAuditEvent {
                event_type: "agent_ended".into(),
                agent_id: agent_name,
                session_id: agent_session,
                tool: String::new(),
                resource: task_str.clone(),
                outcome: if exit_code == 0 {
                    "success".into()
                } else {
                    format!("exit_code_{}", exit_code)
                },
                detail: serde_json::json!({"exit_code": exit_code, "branch": &wt.branch_name}),
                ts: chrono::Utc::now().to_rfc3339(),
            });

            info!(
                task = %task_str,
                exit_code,
                branch = %wt.branch_name,
                "Agent finished"
            );

            Ok(TaskResult {
                task: task_str,
                worktree: wt,
                exit_code,
            })
        });
        handles.push(handle);
    }

    // Collect results
    let mut completed_worktrees: Vec<TaskResult> = Vec::new();
    let mut failed_count = 0u32;

    for handle in handles {
        match handle.await {
            Ok(Ok(result)) => {
                if result.exit_code == 0 {
                    info!(task = %result.task, "Task succeeded");
                    completed_worktrees.push(result);
                } else {
                    tracing::warn!(
                        task = %result.task,
                        exit_code = result.exit_code,
                        "Task failed (non-zero exit)"
                    );
                    failed_count += 1;
                    // Discard failed worktree
                    let _ = result.worktree.discard();
                }
            }
            Ok(Err(e)) => {
                failed_count += 1;
                tracing::error!(error = %e, "Task error");
            }
            Err(e) => {
                failed_count += 1;
                tracing::error!(error = %e, "Task panicked");
            }
        }
    }

    let completed_count = completed_worktrees.len() as u32;
    info!(
        completed = completed_count,
        failed = failed_count,
        cost = %cost_tracker.display(),
        "All agents finished"
    );

    // Show diffs for completed worktrees
    for result in &completed_worktrees {
        let diff_stat = result.worktree.diff().unwrap_or_default();
        if !diff_stat.trim().is_empty() {
            info!(task = %result.task, branch = %result.worktree.branch_name, "\n{diff_stat}");
        }
    }

    // Auto-PR: create a GitHub PR for each completed worktree
    if auto_pr && !completed_worktrees.is_empty() {
        info!(
            "Creating GitHub PRs for {} completed tasks",
            completed_worktrees.len()
        );
        for result in &completed_worktrees {
            let title = format!("agentum: {}", result.task);
            let body = format!(
                "Automated by Agentum Launcher parallel orchestration.\n\n**Task:** {}\n**Branch:** `{}`",
                result.task, result.worktree.branch_name
            );
            // Push the branch first
            let push_output = std::process::Command::new("git")
                .args(["push", "-u", "origin", &result.worktree.branch_name])
                .output();
            match push_output {
                Ok(o) if o.status.success() => {
                    match worktree::create_pr(&result.worktree.branch_name, &title, &body) {
                        Ok(url) => info!(task = %result.task, url = %url, "PR created"),
                        Err(e) => {
                            tracing::warn!(task = %result.task, error = %e, "PR creation failed")
                        }
                    }
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    tracing::warn!(task = %result.task, stderr = %stderr.trim(), "git push failed — skipping PR");
                }
                Err(e) => tracing::warn!(task = %result.task, error = %e, "git push failed"),
            }
        }
    }

    // Print summary for `agentum review`
    if !completed_worktrees.is_empty() {
        info!("Completed worktrees available for review:");
        for result in &completed_worktrees {
            info!(
                "  agentum-shield review --branch {}",
                result.worktree.branch_name
            );
        }
    }

    // Don't drop worktrees — keep them alive for review/apply/discard.
    // Transfer ownership by leaking (they'll be cleaned up by review/apply/discard commands).
    for result in completed_worktrees {
        std::mem::forget(result.worktree);
    }

    // Emit parallel session end event
    audit_buffer.append(audit_buffer::LocalAuditEvent {
        event_type: "parallel_session_ended".into(),
        agent_id: "parallel-orchestrator".into(),
        session_id: parallel_session_id,
        tool: String::new(),
        resource: String::new(),
        outcome: if failed_count == 0 {
            "success".into()
        } else {
            format!("{}_failed", failed_count)
        },
        detail: serde_json::json!({
            "completed": completed_count,
            "failed": failed_count,
            "elapsed_secs": start_time.elapsed().as_secs(),
            "cost": cost_tracker.display(),
        }),
        ts: chrono::Utc::now().to_rfc3339(),
    });

    // Stop policy sync and periodic flush, then do final flush
    policy_sync_handle.abort();
    flush_handle.abort();
    match audit_buffer.flush_to_gateway(&gateway, &api_key).await {
        Ok(n) => info!(flushed = n, "final parallel audit flush complete"),
        Err(e) => tracing::warn!(error = %e, "final parallel audit flush failed"),
    }

    // Wait for the TUI thread to finish (user presses 'q')
    if let Some(handle) = tui_handle {
        info!("Press 'q' in the dashboard to exit");
        let _ = handle.join();
    }

    if failed_count > 0 {
        anyhow::bail!("{} of {} tasks failed", failed_count, task_list.len());
    }
    Ok(())
}

async fn terminate_child(child: &mut tokio::process::Child) {
    // Try graceful shutdown first
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill().await;
    }

    // Wait up to 5 seconds for graceful exit
    match tokio::time::timeout(Duration::from_secs(5), child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            tracing::warn!("Child did not exit after SIGTERM — sending SIGKILL");
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

#[cfg(test)]
mod tests {
    /// The default EnvFilter string used when `RUST_LOG` is unset must
    /// parse successfully. EnvFilter's "would-enable" API is not stable enough
    /// to assert against directly; the load-bearing check is the integration
    /// smoke. This test just guards against typos
    /// in the literal so the daemon doesn't panic on startup.
    #[test]
    fn default_env_filter_includes_audit_endpoint_target() {
        use tracing_subscriber::EnvFilter;
        let f: Result<EnvFilter, _> = "agentum_shield=info,agentum::audit::endpoint=info".parse();
        assert!(f.is_ok(), "default RUST_LOG filter must parse: {f:?}");
    }
}
