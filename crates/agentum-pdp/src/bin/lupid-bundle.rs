//! `lupid-bundle` — the local, central-free bundle authoring CLI for the
//! open-source Agentum/Lupid engine (ENG-2).
//!
//! The PDP server (`agentum-pdp`) normally cold-loads its `EnforcementBundle`
//! from a bundle pushed by the proprietary central plane. That makes the OSS
//! engine a husk: there is no way to author a bundle offline. This binary
//! closes that gap.
//!
//! `lupid-bundle init` takes a customer-authored `<agent>.lupid.yaml` manifest,
//! compiles it to Cedar (via `agentum-manifest`, the same DB-free compiler the
//! platform uses), assembles a seed [`EnforcementBundle`], and writes it —
//! AES-256-GCM encrypted with the operator-secret-derived cache key — to the
//! exact path the PDP server reads on cold start (`<out-dir>/<agent_id>.cedar`).
//!
//! Key-match contract: the PDP derives its disk-cache key from
//! `AGENTUM_OPERATOR_SECRET` via [`agentum_pdp::sync::derive_cache_key`]. This
//! CLI derives the key the same way from the SAME secret, so a PDP launched
//! with the matching `AGENTUM_OPERATOR_SECRET` + `PDP_POLICY_CACHE_DIR` reads
//! the bundle back verbatim. The PDP has no plaintext-bundle read path
//! (`load_bundle_from_disk` always decrypts), so this CLI always encrypts and
//! always requires a secret.
//!
//! This is a NEW binary in the `agentum-pdp` crate; it does not touch the
//! server's env-driven `main.rs` entry point.

use std::path::PathBuf;

use agentum_pdp::bundle_authoring::{compile_manifest, parse_and_validate, resolve_agent_id};
use agentum_pdp::sync::{derive_cache_key, persist_bundle_to_disk};
use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

/// Default cache dir — mirrors the PDP server's `PDP_POLICY_CACHE_DIR` default
/// (`agentum_pdp::config::Config::policy_cache_dir`).
const DEFAULT_CACHE_DIR: &str = "/var/lib/agentum/pdp";

/// Env var the PDP server reads for its 64-hex operator secret
/// (`agentum_pdp::config::Config::operator_secret`). The cache key is derived
/// from this same value on both sides.
const OPERATOR_SECRET_ENV: &str = "AGENTUM_OPERATOR_SECRET";

#[derive(Debug, Parser)]
#[command(
    name = "lupid-bundle",
    about = "Compile a Lupid manifest into a seed EnforcementBundle on the local PDP disk cache — offline, no central required."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compile `<manifest>` to Cedar and write a seed EnforcementBundle to the
    /// PDP disk cache so a local PDP can cold-start from it with no central.
    Init(InitArgs),
}

#[derive(Debug, Parser)]
struct InitArgs {
    /// Path to the `<agent>.lupid.yaml` manifest to compile.
    #[arg(long)]
    manifest: PathBuf,

    /// Directory to write the bundle into. Defaults to the PDP cache-dir
    /// convention (`PDP_POLICY_CACHE_DIR`, default `/var/lib/agentum/pdp`).
    /// The file written is `<out-dir>/<agent_id>.cedar`.
    #[arg(long)]
    out_dir: Option<PathBuf>,

    /// Stable agent identifier this bundle governs. Defaults to
    /// `metadata.agent_id` then `metadata.name` from the manifest.
    #[arg(long)]
    agent_id: Option<String>,

    /// 64-hex-character operator secret used to derive the AES-256 cache key.
    /// Falls back to the `AGENTUM_OPERATOR_SECRET` env var. This MUST match the
    /// secret the PDP runs with or it will not be able to decrypt the bundle.
    #[arg(long)]
    operator_secret_hex: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init(args) => run_init(args),
    }
}

fn run_init(args: InitArgs) -> Result<()> {
    // 1. Read + parse + validate the manifest (shared with mock-central).
    let yaml = std::fs::read_to_string(&args.manifest)
        .with_context(|| format!("failed to read manifest at {}", args.manifest.display()))?;
    let manifest = parse_and_validate(&yaml)
        .with_context(|| format!("manifest at {}", args.manifest.display()))?;

    // 2. Resolve the agent id (flag > manifest.agent_id > manifest.name).
    let agent_id = resolve_agent_id(args.agent_id.as_deref(), &manifest)?;

    // 3. Compile manifest → seed EnforcementBundle (shared with mock-central).
    let compiled = compile_manifest(&manifest, &agent_id)?;
    let tool_count = compiled.tool_count;
    let cap_count = compiled.cap_count;
    let policy_count = compiled.policy_count;
    let bundle = compiled.bundle;

    // 6. Resolve the cache key (before consuming `args`) + the output path,
    //    then persist (encrypted).
    let secret = resolve_secret(&args)?;
    let secret_bytes = decode_secret_hex(&secret)?;
    let cache_key = derive_cache_key(&secret_bytes);

    let out_dir = args
        .out_dir
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CACHE_DIR));
    std::fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create out-dir {}", out_dir.display()))?;
    let out_path = out_dir.join(format!("{agent_id}.cedar"));

    persist_bundle_to_disk(&out_path, &bundle, &cache_key);
    if !out_path.exists() {
        bail!(
            "bundle write to {} did not produce a file (serialisation error?)",
            out_path.display()
        );
    }

    // 7. Print the result + the exact launch command.
    println!("wrote seed EnforcementBundle:");
    println!("  file:         {}", out_path.display());
    println!("  agent_id:     {agent_id}");
    println!("  tools:        {tool_count}");
    println!("  capabilities: {cap_count}");
    println!("  policies:     {policy_count}");
    println!();
    println!("launch a local PDP that cold-starts from this bundle (matching secret + cache dir):");
    println!(
        "  {OPERATOR_SECRET_ENV}={secret} \\\n    PDP_POLICY_CACHE_DIR={} \\\n    agentum-pdp --agent-id {agent_id}",
        out_dir.display()
    );

    Ok(())
}

/// Resolve the operator secret: `--operator-secret-hex` > env.
fn resolve_secret(args: &InitArgs) -> Result<String> {
    if let Some(s) = &args.operator_secret_hex {
        let s = s.trim();
        if !s.is_empty() {
            return Ok(s.to_string());
        }
    }
    match std::env::var(OPERATOR_SECRET_ENV) {
        Ok(s) if !s.trim().is_empty() => Ok(s.trim().to_string()),
        _ => bail!(
            "no operator secret: pass --operator-secret-hex or set {OPERATOR_SECRET_ENV} \
             (64 hex chars / 32 bytes). The PDP must run with the same secret to decrypt the bundle."
        ),
    }
}

/// Decode + validate the 64-hex operator secret (mirrors
/// `agentum_pdp::config::Config::secret_bytes`).
fn decode_secret_hex(secret: &str) -> Result<Vec<u8>> {
    let bytes = hex::decode(secret).context("operator secret is not valid hex")?;
    if bytes.len() != 32 {
        bail!(
            "operator secret must be exactly 64 hex characters (32 bytes), got {} bytes",
            bytes.len()
        );
    }
    Ok(bytes)
}
