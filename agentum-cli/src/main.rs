use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use clap::{parser::ValueSource, CommandFactory, FromArgMatches, Parser, Subcommand};
use clap_complete::{generate, Shell};

mod api_client;
mod commands;
mod config;
mod output;
mod pool_env;
mod state;
mod telemetry;

use api_client::ApiClient;
use config::CliConfig;
use output::OutputFormat;

#[derive(Debug, Parser)]
#[command(
    name = "agentum",
    about = "Agentum — Agentic IAM platform CLI",
    version
)]
struct Cli {
    /// Agentum API base URL
    #[arg(long, env = "AGENTUM_API_URL", default_value = "http://localhost:7071")]
    api_url: String,

    /// Bearer JWT for authenticated API calls
    #[arg(long, env = "AGENTUM_TOKEN")]
    token: Option<String>,

    /// API key for management API authentication
    #[arg(long, env = "AGENTUM_API_KEY")]
    api_key: Option<String>,

    /// Output format
    #[arg(long, value_enum, default_value = "json")]
    output: OutputFormat,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Administrative operations (API keys, etc.)
    Admin {
        #[command(subcommand)]
        cmd: commands::admin::AdminCmd,
    },
    /// Agent management
    Agent {
        #[command(subcommand)]
        cmd: commands::agent::AgentCmd,
    },
    /// Audit log queries and management
    Audit {
        #[command(subcommand)]
        cmd: commands::audit::AuditCmd,
    },
    /// Operator session management (`lupid auth login` / `status` / `logout`)
    Auth {
        #[command(subcommand)]
        cmd: commands::auth::AuthCmd,
    },
    /// Manifest revisions: `lupid revision push <manifest.yaml>`
    Revision {
        #[command(subcommand)]
        cmd: commands::revision::RevisionCmd,
    },
    /// Policy management
    Policy {
        #[command(subcommand)]
        cmd: commands::policy::PolicyCmd,
    },
    /// Tenant identity schema management
    Schema {
        #[command(subcommand)]
        cmd: commands::schema::SchemaCmd,
    },
    /// Start the Agentum API server
    Serve {
        /// Port to listen on
        #[arg(long, default_value = "7071")]
        port: u16,
        /// PostgreSQL database URL
        #[arg(
            long,
            env = "DATABASE_URL",
            default_value = "postgres://agentum:agentum_secret@localhost:5432/agentum"
        )]
        db_url: String,
    },
    /// Start both gateway proxy and API server
    Start {
        /// Gateway mode: observe (log only) or enforce (log + block).
        /// When unset, the effective mode comes from `gateway_mode` in the
        /// loaded config (which itself defaults to `enforce` per D4 / ADR-0007).
        #[arg(long, env = "AGENTUM__GATEWAY_MODE")]
        mode: Option<String>,
        /// HTTP MITM proxy port
        #[arg(long, default_value = "7070")]
        gateway_port: u16,
        /// API and dashboard port
        #[arg(long, default_value = "7071")]
        api_port: u16,
        /// MCP Identity Gateway port
        #[arg(long, default_value = "7072")]
        mcp_port: u16,
        /// PostgreSQL database URL
        #[arg(
            long,
            env = "DATABASE_URL",
            default_value = "postgres://agentum:agentum_secret@localhost:5432/agentum"
        )]
        db_url: String,
    },
    /// Session management
    Session {
        #[command(subcommand)]
        cmd: commands::session::SessionCmd,
    },
    /// Human-in-the-loop request management
    Hitl {
        #[command(subcommand)]
        cmd: commands::hitl::HitlCmd,
    },
    /// Alert management
    Alert {
        #[command(subcommand)]
        cmd: commands::alert::AlertCmd,
    },
    /// Vault credential management
    Vault {
        #[command(subcommand)]
        cmd: commands::vault::VaultCmd,
    },
    /// MCP gateway management
    Mcp {
        #[command(subcommand)]
        cmd: commands::mcp::McpCmd,
    },
    /// Compliance reports
    Compliance {
        #[command(subcommand)]
        cmd: commands::compliance::ComplianceCmd,
    },
    /// Tenant management (SuperAdmin only)
    Tenant {
        #[command(subcommand)]
        cmd: commands::tenant::TenantCmd,
    },
    /// Operator account management
    Operator {
        #[command(subcommand)]
        cmd: commands::operator::OperatorCmd,
    },
    /// PII pipeline operator tooling (Y08): generate secrets, test patterns,
    /// validate manifests, reverse tokenized values.
    Pii {
        #[command(subcommand)]
        cmd: commands::pii::PiiCmd,
    },
    /// SuperAdmin operations
    Superadmin {
        #[command(subcommand)]
        cmd: commands::superadmin::SuperAdminCmd,
    },
    /// CLI configuration management
    Config {
        #[command(subcommand)]
        cmd: commands::config_cmd::ConfigCmd,
    },
    /// Shadow agent management (unregistered agents detected by traffic analysis)
    Shadow {
        #[command(subcommand)]
        cmd: commands::shadow::ShadowCmd,
    },
    /// Health checks
    Health {
        #[command(subcommand)]
        cmd: commands::health::HealthCmd,
    },
    /// Operator hygiene checks. Today: `agentum doctor config`
    /// validates the active config and lints the YAML for inline secrets.
    Doctor {
        #[command(subcommand)]
        cmd: commands::doctor::DoctorCmd,
    },
    /// One-command webapp onboarding (wraps POST /sdk/register).
    Onboard(commands::onboard::OnboardArgs),
    /// One-shot backfill commands
    Backfill {
        #[command(subcommand)]
        cmd: commands::backfill_agent_users::BackfillCmd,
    },
    /// Generate shell completions and print them to stdout
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
        /// Write completions to this file instead of stdout
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    agentum_core::install_db_drivers();

    // Parse via explicit ArgMatches so we can ask clap whether `--output`
    // was actually passed on the command line. `schema pull` defaults to
    // YAML when the user did not specify a format; every other subcommand
    // honors the global default (`json`) unchanged.
    //
    // Resolve the program name from argv[0] so `--help`/usage self-report the
    // name the binary was invoked as — `lupid` (the product brand alias) or
    // `agentum` — rather than the compile-time default. Both bins share this
    // entrypoint (see Cargo.toml).
    // `clap`'s `Str` only accepts `&'static str`, so leak the resolved name
    // once at startup (it lives for the whole process anyway).
    let bin_name: &'static str = Box::leak(
        std::env::args()
            .next()
            .as_deref()
            .map(std::path::Path::new)
            .and_then(|p| p.file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "agentum".to_string())
            .into_boxed_str(),
    );
    let matches = Cli::command()
        .name(bin_name)
        .bin_name(bin_name)
        .get_matches();
    let cli = Cli::from_arg_matches(&matches)
        .map_err(|e| anyhow::anyhow!("argument parse error: {e}"))?;
    let output_explicit = matches.value_source("output") == Some(ValueSource::CommandLine);

    let _guard = telemetry::init_tracing(
        "agentum-api",
        std::env::var("OTLP_ENDPOINT").ok().as_deref(),
    );

    // Load config file (~/.agentum/config.toml), apply as defaults.
    let cfg_file = CliConfig::load().unwrap_or_default();

    // Resolve effective values: CLI flag > env > config file > default
    let api_url = if cli.api_url == "http://localhost:7071" {
        cfg_file
            .api_url
            .as_deref()
            .unwrap_or("http://localhost:7071")
            .to_string()
    } else {
        cli.api_url.clone()
    };

    let token: Option<String> = cli.token.clone().or_else(|| cfg_file.token.clone());

    let api_key: Option<String> = cli.api_key.clone().or_else(|| cfg_file.api_key.clone());

    let output = if cli.output == OutputFormat::Json {
        // Check if config file has a different default
        if let Some(fmt) = &cfg_file.default_output {
            if fmt == "table" {
                OutputFormat::Table
            } else {
                OutputFormat::Json
            }
        } else {
            cli.output
        }
    } else {
        cli.output
    };

    // Build the typed SDK client (for commands that use it directly).
    let sdk_client = {
        let mut c = agentum_sdk::AgentumClient::new(&api_url);
        if let Some(ref t) = token {
            c = c.with_token(t.as_str());
        }
        if let Some(ref k) = api_key {
            c = c.with_api_key(k.as_str());
        }
        Arc::new(c)
    };

    // Build the raw ApiClient (for commands that need endpoints not in SDK).
    let api = Arc::new(ApiClient::new(
        &api_url,
        token.as_deref(),
        api_key.as_deref(),
    ));

    match cli.command {
        Commands::Admin { cmd } => commands::admin::run(cmd, api, output).await?,
        Commands::Agent { cmd } => commands::agent::run(cmd, sdk_client, api, output).await?,
        Commands::Audit { cmd } => commands::audit::run(cmd, api, output).await?,
        Commands::Auth { cmd } => commands::auth::run(cmd).await?,
        Commands::Revision { cmd } => commands::revision::run(cmd).await?,
        Commands::Policy { cmd } => commands::policy::run(cmd, sdk_client, api, output).await?,
        Commands::Schema { cmd } => {
            commands::schema::run(cmd, api, output, output_explicit).await?
        }
        Commands::Session { cmd } => commands::session::run(cmd, sdk_client, api, output).await?,
        Commands::Hitl { cmd } => commands::hitl::run(cmd, sdk_client, api, output).await?,
        Commands::Alert { cmd } => commands::alert::run(cmd, sdk_client, api, output).await?,
        Commands::Vault { cmd } => commands::vault::run(cmd, sdk_client, api, output).await?,
        Commands::Mcp { cmd } => commands::mcp::run(cmd, sdk_client, api, output).await?,
        Commands::Compliance { cmd } => {
            commands::compliance::run(cmd, sdk_client, api, output).await?
        }
        Commands::Tenant { cmd } => commands::tenant::run(cmd, api, output).await?,
        Commands::Operator { cmd } => commands::operator::run(cmd, api, output).await?,
        Commands::Pii { cmd } => commands::pii::run(cmd)?,
        Commands::Superadmin { cmd } => commands::superadmin::run(cmd, api, output).await?,
        Commands::Config { cmd } => commands::config_cmd::run(cmd)?,
        Commands::Shadow { cmd } => commands::shadow::run(cmd, sdk_client, output).await?,
        Commands::Health { cmd } => commands::health::run(cmd, sdk_client, output).await?,
        Commands::Doctor { cmd } => commands::doctor::run(cmd, sdk_client, output).await?,
        Commands::Onboard(args) => commands::onboard::run(args, api, output).await?,
        Commands::Backfill { cmd } => commands::backfill_agent_users::run(cmd).await?,
        Commands::Serve { port, db_url } => {
            serve(port, &db_url).await?;
        }
        Commands::Start {
            mode,
            gateway_port,
            api_port,
            mcp_port,
            db_url,
        } => {
            start_all(mode.as_deref(), gateway_port, api_port, mcp_port, &db_url).await?;
        }
        Commands::Completions { shell, out } => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            if let Some(path) = out {
                let mut file = std::fs::File::create(&path)?;
                generate(shell, &mut cmd, name, &mut file);
                println!("Completions written to {}", path.display());
            } else {
                generate(shell, &mut cmd, name, &mut std::io::stdout());
            }
        }
    }

    Ok(())
}

/// Run the embedded sqlx migrations, self-healing the cold-bootstrap
/// defect on a fresh database.
///
/// Migration 116 (`alerts_workspace_project`) `ALTER`s `alert_rules` before
/// migration 120 (`alert_rules`) creates it. On a fresh DB the
/// in-order migrator aborts at 116 with `relation "alert_rules" does not
/// exist`. The host `make migrate` target works around this with a two-phase
/// shim (`scripts/ws37_premigrate_alert_tables.sql`), but the container runs
/// THIS embedded migrator, which the Makefile shim never touches — so a fresh
/// `docker compose up` / `make rebuild` would crash-loop at 116.
///
/// Fix: if the run aborts because `alert_rules` is missing, migrations 0..115
/// have already committed (so `tenants` exists and the shim's FK is
/// satisfiable) — apply the same shim, then resume the migrator. The resume
/// disables the advisory migration lock because the aborted first run may have
/// leaked it on a pooled connection, and cold bootstrap is single-process so
/// the lock is unnecessary here.
///
/// Idempotent: an already-migrated DB returns `Ok` on the first run and the
/// shim never executes; the shim's `CREATE ... IF NOT EXISTS` statements are
/// no-ops if migration 120 later re-runs them.
async fn run_db_migrations(pool: &sqlx::AnyPool) -> Result<()> {
    match sqlx::migrate!("../migrations").run(pool).await {
        Ok(()) => Ok(()),
        Err(err) => {
            let msg = err.to_string().to_lowercase();
            let cold_bootstrap = msg.contains("alert_rules") && msg.contains("does not exist");
            if !cold_bootstrap {
                return Err(err.into());
            }
            tracing::warn!(
                error = %err,
                "WS-37 cold-bootstrap: alert_rules missing before migration 116; \
                 applying pre-create shim then resuming migrations"
            );
            const SHIM: &str = include_str!("../../scripts/ws37_premigrate_alert_tables.sql");
            for statement in SHIM.split(';') {
                let statement = statement.trim();
                if statement.is_empty() {
                    continue;
                }
                sqlx::query(statement)
                    .execute(pool)
                    .await
                    .map_err(|e| anyhow::anyhow!("WS-37 alert_rules bootstrap shim failed: {e}"))?;
            }
            let mut resume = sqlx::migrate!("../migrations");
            resume.set_locking(false);
            resume.run(pool).await?;
            Ok(())
        }
    }
}

async fn serve(port: u16, db_url: &str) -> Result<()> {
    let cfg = agentum_core::config::AgentumConfig::load()?;
    cfg.validate()?;

    let effective_url = if db_url == "postgres://agentum:agentum_secret@localhost:5432/agentum" {
        cfg.database_url.as_str()
    } else {
        db_url
    };

    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(pool_env::max_connections())
        .min_connections(pool_env::min_connections())
        .acquire_timeout(pool_env::acquire_timeout())
        .idle_timeout(std::time::Duration::from_secs(600))
        .max_lifetime(std::time::Duration::from_secs(1800))
        .test_before_acquire(false)
        .connect(effective_url)
        .await?;

    run_db_migrations(&pool).await?;

    let state = Arc::new(agentum_api::AppState::from_config(&cfg, pool.clone()).await?);
    // M2 — opt-in first-admin bootstrap (AGENTUM_BOOTSTRAP_ADMIN_EMAIL). No-op
    // unless the env var is set AND the tenant has no admin-class grant.
    agentum_api::first_admin_bootstrap::run_from_env(&state).await;
    // Task D — deploy-time governance settings (self-approval switch).
    agentum_api::governance_bootstrap::run_from_env(&state).await;

    // Cross-process policy reload fanout. See `start_all` for
    // the rationale; the same wiring applies to API-only deployments
    // running behind a load balancer.
    {
        let policy_for_listener = Arc::clone(&state.policy);
        let pool_for_listener = pool.clone();
        let db_url_for_policy_listener = cfg.database_url.clone();
        match agentum_authz::spawn_policy_notify_listener(
            policy_for_listener,
            pool_for_listener,
            &db_url_for_policy_listener,
        )
        .await
        {
            Ok(_handle) => {
                tracing::info!("policy LISTEN/NOTIFY listener spawned");
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "policy LISTEN/NOTIFY listener failed to start — operators must hit /policies/reload on each replica manually"
                );
            }
        }
    }

    // Rehydrate the in-memory endpoint chain registry from PG before
    // the router accepts traffic. Hydration must complete pre-bind so the
    // first segment can't TOFU and overwrite a durable row.
    if let Err(e) =
        agentum_api::routes::endpoint_logs::hydrate_endpoint_chain_state(&state.pool).await
    {
        tracing::warn!(
            error = %e,
            "endpoint chain-state hydrate failed; in-memory only this boot"
        );
    }

    let app = agentum_api::build_router(state.clone());
    // Thread `database_url` through for the PgListener bridge.
    agentum_api::spawn_background_tasks(effective_url.to_string(), state.clone());

    let bind_host = std::env::var("AGENTUM_BIND_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let addr = format!("{bind_host}:{port}");
    tracing::info!("Agentum API server listening on http://{addr}");

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

async fn start_all(
    mode: Option<&str>,
    gateway_port: u16,
    api_port: u16,
    mcp_port: u16,
    db_url: &str,
) -> Result<()> {
    // Audit store + FlightRecorder come from api_state now. Keep the import
    // list lean.
    #[allow(unused_imports)]
    use agentum_audit::{DbAuditStore, FlightRecorder};
    use agentum_authn::{JwtVerifier, RevocationBlocklist};
    use agentum_authz::{CapabilityTokenIssuer, DataClassifier};
    use agentum_gateway::{
        build_h2_connector, build_upstream_tls_connector, run_proxy, BufferPool, EbpfCache,
        EnforcerPipeline, GatewayMode, GatewayState, Http2Pool, LocalCa, ShadowProbe, UpstreamPool,
    };
    use agentum_identity::{AgentRegistry, CredentialEncryptor, ShadowDetector};

    // Validate config BEFORE the DB pool opens — catches missing secrets
    // (operator_secret_hex, capability_secret_hex, encryption_key_hex) in <10ms
    // instead of waiting for a 3-second pool acquire timeout to mask the real
    // failure behind "pool timed out while waiting for an open connection".
    let cfg = agentum_core::config::AgentumConfig::load()?;
    cfg.validate()?;

    // Resolve the effective gateway mode with precedence:
    //   explicit --mode / AGENTUM__GATEWAY_MODE  >  config.gateway_mode  >  enforce
    // `config.gateway_mode` is already validated to be `observe`/`enforce` by
    // `cfg.validate()` above, and itself defaults to `enforce` (D4 / ADR-0007).
    // An unset flag must NOT silently boot Observe — that defeats safe-by-default.
    let mode = mode.unwrap_or(cfg.gateway_mode.as_str());

    let pool = sqlx::any::AnyPoolOptions::new()
        .max_connections(pool_env::max_connections())
        .min_connections(pool_env::min_connections())
        .acquire_timeout(pool_env::acquire_timeout())
        .idle_timeout(std::time::Duration::from_secs(600))
        .max_lifetime(std::time::Duration::from_secs(1800))
        .test_before_acquire(false)
        .connect(db_url)
        .await?;
    run_db_migrations(&pool).await?;
    let api_state = Arc::new(agentum_api::AppState::from_config(&cfg, pool.clone()).await?);
    // M2 — opt-in first-admin bootstrap (see the `serve` path).
    agentum_api::first_admin_bootstrap::run_from_env(&api_state).await;
    // Task D — deploy-time governance settings (self-approval switch).
    agentum_api::governance_bootstrap::run_from_env(&api_state).await;

    // Rehydrate the in-memory endpoint chain registry from PG before
    // the router accepts traffic. Same rationale as the `serve` path.
    if let Err(e) =
        agentum_api::routes::endpoint_logs::hydrate_endpoint_chain_state(&api_state.pool).await
    {
        tracing::warn!(
            error = %e,
            "endpoint chain-state hydrate failed; in-memory only this boot"
        );
    }

    let api_app = agentum_api::build_router(api_state.clone());
    // Thread `database_url` through for the PgListener bridge.
    agentum_api::spawn_background_tasks(db_url.to_string(), api_state.clone());

    let bind_host = std::env::var("AGENTUM_BIND_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let api_addr = format!("{bind_host}:{api_port}");
    let api_listener = tokio::net::TcpListener::bind(&api_addr).await?;
    tracing::info!("Agentum API on http://{api_addr}");

    // Resolve via configured KMS provider. Fallback to a
    // random key only when explicitly in dev (local backend + empty hex);
    // production startup fails fast on KMS errors.
    let encryptor = match agentum_api::state::build_root_encryptor(&cfg).await {
        Ok(e) => e,
        Err(e) if cfg.kms_provider == "local" && cfg.encryption_key_hex.is_empty() => {
            tracing::warn!(error = %e, "dev fallback: generating ephemeral encryption key");
            let (ephemeral, _) = CredentialEncryptor::generate();
            ephemeral
        }
        Err(e) => return Err(e.into()),
    };
    let encryptor_arc = Arc::new(encryptor.clone());
    let registry = Arc::new(AgentRegistry::new(pool.clone(), encryptor));
    let blocklist = Arc::new(RevocationBlocklist::load_from_db(pool.clone()).await?);
    Arc::clone(&blocklist).spawn_pruning_task();
    let verifier = Arc::new(JwtVerifier::new(registry.clone(), blocklist.clone()));

    // Cross-replica revocation propagation — two-layer strategy:
    //   1. PG LISTEN/NOTIFY for sub-millisecond fanout when Postgres is the backend.
    //   2. The 100ms DB poller is the correctness backstop (covers SQLite and
    //      reconnect windows where NOTIFY may drop).
    let verifier_for_poller = Arc::clone(&verifier);
    let _revocation_poller = Arc::clone(&blocklist).spawn_revocation_poller(
        std::time::Duration::from_millis(100),
        Arc::new(move |jti: &str| {
            verifier_for_poller.invalidate_cached_jti(jti);
        }),
    );
    let verifier_for_listener = Arc::clone(&verifier);
    let db_url_for_listener = cfg.database_url.clone();
    match Arc::clone(&blocklist)
        .spawn_notify_listener(
            &db_url_for_listener,
            Arc::new(move |jti: &str| {
                verifier_for_listener.invalidate_cached_jti(jti);
            }),
        )
        .await
    {
        Ok(_handle) => {
            tracing::info!("revocation LISTEN/NOTIFY listener spawned");
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "revocation LISTEN/NOTIFY listener failed to start — relying on 100ms poller"
            );
        }
    }

    // Cross-process Cedar policy reload fanout. Mirrors the
    // revocation LISTEN/NOTIFY pattern above: this process subscribes to
    // `agentum_policy_reload`, and every NOTIFY (emitted by the API
    // reload callback in state.rs) triggers `reload_tenant(payload)` on
    // this engine. Closes the API↔gateway split-brain.
    //
    // The engine's hash-equality short-circuit makes the self-NOTIFY
    // ring terminate in one round: the origin replica's own LISTEN
    // receives its own NOTIFY, calls reload_tenant, computes the same
    // hash, no-ops, and the callback suppresses the re-NOTIFY.
    {
        let policy_for_listener = Arc::clone(&api_state.policy);
        let pool_for_listener = pool.clone();
        let db_url_for_policy_listener = cfg.database_url.clone();
        match agentum_authz::spawn_policy_notify_listener(
            policy_for_listener,
            pool_for_listener,
            &db_url_for_policy_listener,
        )
        .await
        {
            Ok(_handle) => {
                tracing::info!("policy LISTEN/NOTIFY listener spawned");
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "policy LISTEN/NOTIFY listener failed to start — operators must hit /policies/reload on each replica manually"
                );
            }
        }
    }

    // Redis pubsub fallback — only enabled when `redis_url` is configured.
    // Covers non-PG-LISTEN deployments (SQLite dev, PG behind a NOTIFY-stripping
    // pooler) and acts as a second channel alongside PG NOTIFY on full stacks.
    if let Some(ref redis_url) = cfg.redis_url {
        let verifier_for_redis = Arc::clone(&verifier);
        match blocklist
            .enable_redis_fanout(
                redis_url,
                Arc::new(move |jti: &str| {
                    verifier_for_redis.invalidate_cached_jti(jti);
                }),
            )
            .await
        {
            Ok(_handle) => {
                tracing::info!("revocation Redis pubsub fanout spawned");
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "revocation Redis pubsub fanout failed to start — relying on PG NOTIFY + poller"
                );
            }
        }
    }

    // Share the API's PolicyEngine with the gateway — otherwise /policies/load
    // and /policies/reload (which mutate api_state.policy) would have no effect
    // on the gateway's enforcement, and Cedar decisions would silently diverge
    // between simulate (API engine) and enforce (gateway engine).
    let policy = api_state.policy.clone();
    let capability = Arc::new(
        CapabilityTokenIssuer::from_hex(&cfg.capability_secret_hex).unwrap_or_else(|_| {
            let (_, hex) = CredentialEncryptor::generate();
            CapabilityTokenIssuer::from_hex(&hex).unwrap()
        }),
    );
    let classifier = Arc::new(DataClassifier::new());
    // Use the API's audit recorder — already wired with the masking
    // pipeline + per-tenant HMAC-salt provider, so gateway
    // emit sites get the same tag/mask/store pipeline as API emit sites.
    // Sharing a single recorder also keeps the ring buffer + DLQ unified.
    let recorder = api_state.recorder.clone();
    let local_ca =
        Arc::new(LocalCa::load_or_generate(&cfg.certs_dir).map_err(|e| anyhow::anyhow!("{e}"))?);
    let tls_connector =
        Arc::new(build_upstream_tls_connector().map_err(|e| anyhow::anyhow!("{e}"))?);
    let h2_connector = Arc::new(build_h2_connector().map_err(|e| anyhow::anyhow!("{e}"))?);
    let upstream_pool = Arc::new(UpstreamPool::new(5));
    let http2_pool = Arc::new(Http2Pool::new());
    let protocol_cache = Arc::new(dashmap::DashMap::with_hasher(ahash::RandomState::new()));
    let buffer_pool = BufferPool::new(64);
    let ebpf_cache = Arc::new(EbpfCache::load("eth0", gateway_port, None));
    let detector = Arc::new(ShadowDetector::new(pool.clone()));
    let shadow = Arc::new(ShadowProbe::new(
        registry.clone(),
        detector,
        recorder.clone(),
    ));

    let gw_mode = match mode {
        "enforce" => GatewayMode::Enforce,
        "observe" => GatewayMode::Observe,
        other => anyhow::bail!(
            "invalid gateway mode '{other}': expected 'observe' or 'enforce' \
             (set via --mode, AGENTUM__GATEWAY_MODE, or gateway_mode in agentum.yaml)"
        ),
    };
    // Mirror gateway/main.rs — honour the
    // AGENTUM__ENFORCER_IDENTITY_MODE env var so the unified `agentum
    // start` can also run in Shield-on-endpoint local-PDP mode.
    let identity_mode = match std::env::var("AGENTUM__ENFORCER_IDENTITY_MODE")
        .unwrap_or_default()
        .as_str()
    {
        "local_device" => {
            let device_id = agentum_core::env_non_empty("AGENTUM__DEVICE_ID")
                .or_else(|| {
                    std::fs::read_to_string("/etc/machine-id")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| {
                    tracing::warn!(
                        "AGENTUM__DEVICE_ID unset/empty and /etc/machine-id unreadable — \
                         using 'unknown-device' for local_device identity"
                    );
                    "unknown-device".into()
                });
            let tenant_id = std::env::var("AGENTUM__DEVICE_TENANT_ID")
                .unwrap_or_else(|_| agentum_core::SYSTEM_TENANT_ID_STR.to_string());
            let trust_level =
                std::env::var("AGENTUM__DEVICE_TRUST_LEVEL").unwrap_or_else(|_| "medium".into());
            tracing::info!(
                %device_id, %tenant_id, %trust_level,
                "enforcer identity mode: local_device"
            );
            agentum_gateway::enforcer::EnforcerIdentityMode::LocalDevice {
                device_id,
                tenant_id,
                trust_level,
            }
        }
        _ => agentum_gateway::enforcer::EnforcerIdentityMode::RequireAuth,
    };
    let enforcer = Arc::new(EnforcerPipeline::new_with_identity(
        verifier.clone(),
        policy.clone(),
        classifier.clone(),
        recorder.clone(),
        encryptor_arc.clone(),
        registry.clone(),
        identity_mode,
    ));
    // Vault service for credential placeholder resolution. CRITICAL: reuse the
    // SAME `VaultService` (and its in-memory lease tracker) that the API request
    // handlers register leases into via `api_state.vault`. Building a *second*
    // VaultService here (its own empty `LeaseTracker` DashMap) was a logical
    // blunder: a lease issued through `POST /vault/issue` (API tracker) was
    // invisible to the gateway's resolver (a different tracker), so every
    // `agentum://SECRET/<lease_id>` injection failed with "lease not found".
    // One shared Arc keeps issuance and resolution on the same tracker.
    let vault = api_state.vault.clone();

    // Load the gateway device tool policy ONCE. R23 §8.1: only its
    // `force_non_streaming` still acts; tool and argument rules are Cedar's
    // (the Gate-3 regex block-list is retired).
    let device_tool_policy =
        agentum_gateway::device_policy_loader::load_gateway_tool_policy(&pool).await;

    let gw_state = GatewayState {
        verifier: verifier.clone(),
        policy: policy.clone(),
        capability,
        classifier: classifier.clone(),
        recorder: recorder.clone(),
        shadow,
        local_ca,
        tls_connector,
        upstream_pool,
        buffer_pool,
        ebpf_cache,
        mode: gw_mode,
        enforcer,
        tls_acceptor_cache: Arc::new(dashmap::DashMap::with_hasher(ahash::RandomState::new())),
        h2_connector,
        protocol_cache,
        http2_pool,
        upstream_proxy: std::env::var("HTTPS_PROXY")
            .ok()
            .or_else(|| std::env::var("https_proxy").ok()),
        device_tool_policy: Some(device_tool_policy),
        vault: Some(vault.clone()),
        proxy_listen_port: gateway_port,
        // Extensible LLM coverage — canonical seed + operator extras
        // (OpenRouter, Vercel AI Gateway, LiteLLM proxies, corporate
        // self-hosted endpoints). See llm_domains::LlmDomainExtras.
        llm_domain_extras: agentum_gateway::llm_domains::LlmDomainExtras::from_env_and_file(),
        // Operator escape hatch: pin specific upstream hosts to the H1.1
        // bytes-passthrough path (skip ALPN H2 promotion). Used to work
        // around upstreams that mis-handle H1→H2 translation. See
        // crates/agentum-gateway/src/force_h1.rs.
        force_h1_hosts: agentum_gateway::force_h1::ForceH1Hosts::from_env(),
        pricing: Arc::new(agentum_audit::PricingBook::from_models(
            cfg.pricing_models.clone(),
        )),
        // Debounced interception-health writer.
        interception_health: agentum_gateway::interception_health::InterceptionHealthWriter::spawn(
            pool.clone(),
        ),
    };
    let gw_addr: std::net::SocketAddr = format!("0.0.0.0:{gateway_port}").parse()?;
    tracing::info!("Agentum HTTP gateway on {gw_addr} (mode={mode})");

    let mcp_session_store = Arc::new(agentum_mcp::McpSessionStore::new(pool.clone()));
    // Share the already-resolved encryptor with the MCP store
    // so all ciphertext in this process comes from one root key.
    let mcp_server_store = Arc::new(agentum_mcp::McpServerStore::new(
        pool.clone(),
        (*encryptor_arc).clone(),
    ));
    // GOVERNED-CAPABILITY-LIFECYCLE Phase 4 W1: build the enforcer WITH the MCP
    // grant store so a Cedar-Allowed `tools/call` is additionally fenced against
    // the agent's `mcp_server_access` grant (server-level + per-tool
    // `allowed_tools`). Closes the gateway-path MCP bypass.
    let mcp_pipeline = Arc::new(agentum_mcp::McpEnforcerPipeline::with_server_store(
        verifier.clone(),
        policy.clone(),
        classifier.clone(),
        recorder.clone(),
        registry.clone(),
        mcp_server_store.clone(),
    ));
    let http_client = Arc::new(
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .connect_timeout(std::time::Duration::from_secs(10))
            .tcp_keepalive(std::time::Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            // Never follow redirects: the upstream URL is validated before the
            // request is sent, and a public upstream could otherwise 302 the
            // gateway to an internal address (cloud metadata, loopback) after
            // that check has passed.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client build"),
    );
    let mcp_state = agentum_mcp::McpGatewayState {
        pipeline: mcp_pipeline,
        session_store: mcp_session_store,
        server_store: mcp_server_store,
        http_client,
        circuit_breaker: Arc::new(agentum_mcp::CircuitBreaker::new()),
        enforce: mode == "enforce",
        dedup_cache: Arc::new(
            moka::sync::Cache::builder()
                .max_capacity(2048)
                .time_to_live(agentum_mcp::DEDUP_TTL)
                .build(),
        ),
        tenant_settings: Some(agentum_mcp::TenantSettingsResolver::new(pool.clone())),
        // Emit `mcp_token_refresh_failed` when an OAuth
        // client-credentials refresh exhausts its grace window.
        flight_recorder: Some(recorder.clone()),
        // Wire the MCP MITM adapter for DLP scanning of MCP tool calls.
        // On by default (safe-by-default per ADR-0007); operators opt out
        // per-deployment by setting `AGENTUM_MCP_DLP_ENABLED=false` (also
        // accepts `0`). The adapter reuses the gateway's `FlightRecorder`.
        mitm_adapter: {
            let enabled = std::env::var("AGENTUM_MCP_DLP_ENABLED")
                .ok()
                .map(|v| {
                    let v = v.trim().to_ascii_lowercase();
                    // Explicit opt-out: AGENTUM_MCP_DLP_ENABLED=false (or "0") disables.
                    !(v == "false" || v == "0")
                })
                .unwrap_or(true); // safe-by-default: DLP on unless explicitly disabled
            if enabled {
                tracing::info!(
                    "Z09: MCP MITM adapter active (safe-by-default). Set AGENTUM_MCP_DLP_ENABLED=false to disable Gate-3 PII scanning on MCP tool calls."
                );
                Some(Arc::new(agentum_mcp::McpMitmAdapter::new(
                    recorder.clone(),
                    mode == "enforce",
                )))
            } else {
                tracing::warn!(
                    "Z09: MCP MITM adapter DISABLED via AGENTUM_MCP_DLP_ENABLED=false. MCP tool-call arguments will NOT be DLP-scanned."
                );
                None
            }
        },
        // Wire the vault service so MCP servers
        // registered with `credential_source` set to `aws_sm`/`hashicorp`/
        // `azure_kv` resolve their credentials at injection time.
        vault: Some(vault.clone()),
    };
    let mcp_addr: std::net::SocketAddr = format!("0.0.0.0:{mcp_port}").parse()?;
    tracing::info!("Agentum MCP gateway on {mcp_addr} (mode={mode})");

    tokio::select! {
        r = axum::serve(api_listener, api_app.into_make_service_with_connect_info::<SocketAddr>()) => r.map_err(|e| anyhow::anyhow!("{e}")),
        r = run_proxy(gw_addr, gw_state) => r.map_err(|e| anyhow::anyhow!("{e}")),
        r = agentum_mcp::run_mcp_gateway(mcp_addr, mcp_state) => r.map_err(|e| anyhow::anyhow!("{e}")),
    }
}
