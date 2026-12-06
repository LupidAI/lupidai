//! `lupid auth login` / `auth status` / `auth logout`.
//!
//! MVP-1 surface: stores an operator session (issued by an OIDC flow
//! against the tenant IdP) in
//! `~/.config/agentum/session.json` chmod 600. The CLI does NOT
//! implement the OIDC browser dance itself in MVP-1; instead, the user
//! pastes the credentials emitted by the dashboard's
//! "Generate CLI session" affordance. The push-token exchange
//! (`POST /api/v1/auth/revision-push-token`) consumes whatever lives
//! in this file as long as it can authenticate against the API.
//!
//! The session shape mirrors the dashboard's HMAC-header format
//! (`X-Agentum-Operator: <email>|<role>|<tenant_id>|<window>.<hmac>`)
//! plus a `dashboard_url` so the `lupid revision push` flow can read
//! it once and POST without further prompts. Refresh / silent
//! re-issuance is deferred.

use std::fs;
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::Subcommand;
use serde::{Deserialize, Serialize};

const SESSION_DIRNAME: &str = "agentum";
const SESSION_FILENAME: &str = "session.json";

#[derive(Debug, Subcommand)]
pub enum AuthCmd {
    /// Store an operator session for use by `lupid revision push`.
    ///
    /// MVP-1: paste the credentials from the dashboard. A future
    /// release will trigger an OIDC browser flow directly.
    Login {
        /// Operator email (the verified identity from the OIDC IdP).
        #[arg(long)]
        email: String,
        /// Role (`owner`, `admin`, `operator`, `viewer`).
        #[arg(long, default_value = "admin")]
        role: String,
        /// Tenant UUID.
        #[arg(long)]
        tenant_id: String,
        /// Base URL of the Agentum API.
        #[arg(long, env = "AGENTUM_API_URL")]
        api_url: String,
        /// Pre-signed HMAC `X-Agentum-Operator` header (paste from the
        /// dashboard's "Generate CLI session" panel). The CLI does not
        /// hold the operator HMAC secret; the dashboard signs the
        /// header for the requested email/role/tenant/window.
        #[arg(long)]
        operator_header: String,
    },
    /// Print the active session metadata (no secrets).
    Status,
    /// Remove the stored session.
    Logout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub email: String,
    pub role: String,
    pub tenant_id: String,
    pub api_url: String,
    pub operator_header: String,
}

fn session_dir() -> Result<PathBuf> {
    let base = dirs::config_dir().ok_or_else(|| {
        anyhow!("could not resolve OS config directory ($XDG_CONFIG_HOME / %APPDATA%)")
    })?;
    Ok(base.join(SESSION_DIRNAME))
}

fn session_path() -> Result<PathBuf> {
    Ok(session_dir()?.join(SESSION_FILENAME))
}

pub fn load_session() -> Result<StoredSession> {
    let path = session_path()?;
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "no session at {} — run `lupid auth login` first",
            path.display()
        )
    })?;
    let sess: StoredSession =
        serde_json::from_str(&raw).context("session file is malformed JSON")?;
    Ok(sess)
}

fn write_session(sess: &StoredSession) -> Result<()> {
    let dir = session_dir()?;
    fs::create_dir_all(&dir).with_context(|| format!("mkdir {}", dir.display()))?;
    let path = session_path()?;
    let raw = serde_json::to_string_pretty(sess).context("serialise session")?;
    fs::write(&path, raw).with_context(|| format!("write {}", path.display()))?;
    set_chmod_600(&path)?;
    Ok(())
}

#[cfg(unix)]
fn set_chmod_600(path: &PathBuf) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_chmod_600(_path: &PathBuf) -> Result<()> {
    // Windows has no equivalent of `chmod 600`; the ACL on the user's
    // %APPDATA% directory is already user-only by default.
    Ok(())
}

pub async fn run(cmd: AuthCmd) -> Result<()> {
    match cmd {
        AuthCmd::Login {
            email,
            role,
            tenant_id,
            api_url,
            operator_header,
        } => {
            let sess = StoredSession {
                email: email.clone(),
                role,
                tenant_id,
                api_url,
                operator_header,
            };
            write_session(&sess)?;
            println!(
                "Saved session for {} → {}",
                email,
                session_path()?.display()
            );
        }
        AuthCmd::Status => {
            let sess = load_session()?;
            // Do NOT print the operator_header — it's an HMAC bearer.
            println!("email:      {}", sess.email);
            println!("role:       {}", sess.role);
            println!("tenant_id:  {}", sess.tenant_id);
            println!("api_url:    {}", sess.api_url);
            println!("session at: {}", session_path()?.display());
        }
        AuthCmd::Logout => {
            let path = session_path()?;
            if path.exists() {
                fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
                println!("removed session at {}", path.display());
            } else {
                println!("no active session at {}", path.display());
            }
        }
    }
    Ok(())
}
