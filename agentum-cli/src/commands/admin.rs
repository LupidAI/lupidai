//! `agentum admin ...` — administrative operations (API keys, etc.).
//!
//! Requires an operator token or API key with `admin` role (or `superadmin`
//! for cross-tenant operations). The backend is responsible for role/tenant
//! enforcement; the CLI is a thin wrapper.

use std::sync::Arc;

use anyhow::{anyhow, Result};
use chrono::Utc;
use clap::Subcommand;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum AdminCmd {
    /// API key management (mint/list/revoke/rotate)
    ApiKeys {
        #[command(subcommand)]
        cmd: ApiKeysCmd,
    },
    /// Tenant IdP (identity provider) administration
    Idp {
        #[command(subcommand)]
        cmd: IdpCmd,
    },
    /// Per-tenant Ed25519 approval-keypair management.
    ///
    /// Provision the keypair every signed-approval flow needs. Without a
    /// minted active key, `POST /revisions/:id/approve` returns
    /// `422 no_active_approval_key`. Each tenant has at most one active
    /// keypair at any time.
    ApprovalKeys {
        #[command(subcommand)]
        cmd: ApprovalKeysCmd,
    },
}

/// `lupid admin approval-keys ...` — manage per-tenant Ed25519 keypair.
#[derive(Debug, Subcommand)]
pub enum ApprovalKeysCmd {
    /// Mint a new active approval key for the tenant. Returns the public
    /// key + key_id; the private half stays KMS-wrapped server-side and
    /// is never exposed.
    ///
    /// On a tenant that already has an active key, the server returns
    /// `409 tenant_already_has_active_approval_key` — use `rotate` to
    /// swap atomically instead.
    Mint {
        /// Target tenant UUID.
        #[arg(long)]
        tenant: String,
    },
    /// List every approval key for the tenant (active + retired +
    /// revoked). Useful for auditing rotation history.
    List {
        /// Target tenant UUID.
        #[arg(long)]
        tenant: String,
    },
    /// Atomically retire the current active key and mint a replacement
    /// inside a single transaction. Idempotent: on a tenant with no
    /// active key, behaves like `mint`.
    Rotate {
        /// Target tenant UUID.
        #[arg(long)]
        tenant: String,
    },
    /// Mark a key as compromised. Signatures previously produced by this
    /// key fail verification immediately. Idempotent on an already-revoked
    /// key.
    Revoke {
        /// Target tenant UUID.
        #[arg(long)]
        tenant: String,
        /// Key UUID to revoke. Find via `lupid admin approval-keys list`.
        #[arg(long = "key-id")]
        key_id: String,
        /// Operator-supplied rationale (incident id, ticket link, …).
        /// Captured on the `ApprovalKeyRevoked` audit row.
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum IdpCmd {
    /// Force-evict the cached JWKS for a tenant so the next verified-mode
    /// session fetches fresh keys. Use after an IdP key rotation or a
    /// suspected key compromise.
    RefreshJwks {
        /// Tenant UUID whose JWKS cache should be evicted.
        #[arg(long)]
        tenant: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApiKeysCmd {
    /// Mint a new API key. Plaintext is printed ONCE — capture it immediately.
    Mint {
        /// Email to associate with the key (also used as actor for audit logs).
        #[arg(long)]
        email: String,
        /// Role: viewer, operator, admin, superadmin.
        #[arg(long, default_value = "operator", value_parser = ["viewer", "operator", "admin", "superadmin"])]
        role: String,
        /// Target tenant (defaults to the caller's tenant).
        #[arg(long)]
        tenant_id: Option<String>,
        /// Bind the key to a single agent. Requests for other agents are rejected.
        #[arg(long = "agent")]
        agent_scope: Option<String>,
        /// Expiration as a duration relative to now (e.g. `30m`, `24h`, `7d`, `90s`).
        /// Mutually exclusive with `--expires-at`.
        #[arg(long, conflicts_with = "expires_at")]
        expires_in: Option<String>,
        /// Expiration as an absolute RFC 3339 timestamp.
        #[arg(long)]
        expires_at: Option<String>,
        /// CIDR allow-list. Repeat the flag for multiple entries (e.g. `--ip-allow 10.0.0.0/8 --ip-allow 192.168.0.0/16`).
        #[arg(long = "ip-allow")]
        ip_allow: Vec<String>,
        /// Scope feature flag. Repeat the flag for multiple features.
        #[arg(long = "scope-features")]
        scope_features: Vec<String>,
    },
    /// List API keys (hashes are never returned).
    List,
    /// Revoke an API key. Idempotent.
    Revoke {
        /// API key UUID.
        id: String,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Rotate an API key — mints a replacement and sets a grace window on the old one.
    Rotate {
        /// API key UUID to rotate.
        id: String,
        /// Grace window in seconds during which both keys authenticate.
        /// Defaults to 24h (86400s) server-side when omitted.
        #[arg(long)]
        grace_seconds: Option<u64>,
    },
}

pub async fn run(cmd: AdminCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        AdminCmd::ApiKeys { cmd } => run_api_keys(cmd, api, fmt).await,
        AdminCmd::Idp { cmd } => run_idp(cmd, api).await,
        AdminCmd::ApprovalKeys { cmd } => run_approval_keys(cmd, api, fmt).await,
    }
}

async fn run_approval_keys(
    cmd: ApprovalKeysCmd,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        ApprovalKeysCmd::Mint { tenant } => {
            let json = api
                .send_json(
                    api.post(&format!("tenants/{tenant}/approval-keys/mint"))
                        .json(&serde_json::json!({})),
                )
                .await?;
            print_json(&json);
        }
        ApprovalKeysCmd::List { tenant } => {
            let json = api
                .send_json(api.get(&format!("tenants/{tenant}/approval-keys")))
                .await?;
            let keys = json["keys"].as_array().cloned().unwrap_or_default();
            if keys.is_empty() {
                println!("No approval keys found for tenant {tenant}.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = keys
                    .iter()
                    .map(|k| {
                        vec![
                            k["key_id"].as_str().unwrap_or("").to_string(),
                            k["status"].as_str().unwrap_or("").to_string(),
                            k["public_key_hex"].as_str().unwrap_or("").to_string(),
                            k["kms_key_id"].as_str().unwrap_or("").to_string(),
                            k["created_at"].as_str().unwrap_or("").to_string(),
                            k["rotated_at"].as_str().unwrap_or("").to_string(),
                            k["revoked_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "key_id",
                        "status",
                        "public_key_hex",
                        "kms_key_id",
                        "created_at",
                        "rotated_at",
                        "revoked_at",
                    ],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        ApprovalKeysCmd::Rotate { tenant } => {
            let json = api
                .send_json(
                    api.post(&format!("tenants/{tenant}/approval-keys/rotate"))
                        .json(&serde_json::json!({})),
                )
                .await?;
            print_json(&json);
        }
        ApprovalKeysCmd::Revoke {
            tenant,
            key_id,
            reason,
        } => {
            let mut body = serde_json::json!({});
            if let Some(r) = reason {
                body["reason"] = r.into();
            }
            let json = api
                .send_json(
                    api.post(&format!("tenants/{tenant}/approval-keys/{key_id}/revoke"))
                        .json(&body),
                )
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

async fn run_idp(cmd: IdpCmd, api: Arc<ApiClient>) -> Result<()> {
    match cmd {
        IdpCmd::RefreshJwks { tenant } => {
            let json = api
                .send_json(
                    api.post(&format!("admin/tenant-idp/{tenant}/refresh-jwks"))
                        .json(&serde_json::json!({})),
                )
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

async fn run_api_keys(cmd: ApiKeysCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        ApiKeysCmd::Mint {
            email,
            role,
            tenant_id,
            agent_scope,
            expires_in,
            expires_at,
            ip_allow,
            scope_features,
        } => {
            let resolved_expires_at = match (expires_in.as_deref(), expires_at.as_deref()) {
                (Some(dur), None) => Some(duration_to_rfc3339(dur)?),
                (None, Some(ts)) => Some(ts.to_string()),
                (None, None) => None,
                (Some(_), Some(_)) => unreachable!("clap `conflicts_with` guards this"),
            };

            let mut body = serde_json::json!({ "email": email, "role": role });
            if let Some(t) = tenant_id {
                body["tenant_id"] = t.into();
            }
            if let Some(a) = agent_scope {
                body["agent_scope"] = a.into();
            }
            if let Some(ts) = resolved_expires_at {
                body["expires_at"] = ts.into();
            }
            if !ip_allow.is_empty() {
                body["ip_allow_cidrs"] = serde_json::Value::from(ip_allow);
            }
            if !scope_features.is_empty() {
                body["scope_features"] = serde_json::Value::from(scope_features);
            }

            let json = api
                .send_json(api.post("admin/api-keys").json(&body))
                .await?;
            print_json(&json);
        }
        ApiKeysCmd::List => {
            let json = api.send_json(api.get("admin/api-keys")).await?;
            let keys = json["keys"].as_array().cloned().unwrap_or_default();
            if keys.is_empty() {
                println!("No API keys found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = keys
                    .iter()
                    .map(|k| {
                        vec![
                            k["id"].as_str().unwrap_or("").to_string(),
                            k["tenant_id"].as_str().unwrap_or("").to_string(),
                            k["email"].as_str().unwrap_or("").to_string(),
                            k["role"].as_str().unwrap_or("").to_string(),
                            k["agent_scope"].as_str().unwrap_or("").to_string(),
                            k["expires_at"].as_str().unwrap_or("").to_string(),
                            k["revoked_at"].as_str().unwrap_or("").to_string(),
                            k["created_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "id",
                        "tenant_id",
                        "email",
                        "role",
                        "agent_scope",
                        "expires_at",
                        "revoked_at",
                        "created_at",
                    ],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        ApiKeysCmd::Revoke { id, yes } => {
            if !yes {
                print!("Revoke API key {id}? This cannot be undone. Type 'yes' to confirm: ");
                use std::io::{self, Write};
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                if input.trim() != "yes" {
                    println!("Aborted.");
                    return Ok(());
                }
            }
            let json = api
                .send_json(api.delete(&format!("admin/api-keys/{id}")))
                .await?;
            print_json(&json);
        }
        ApiKeysCmd::Rotate { id, grace_seconds } => {
            let mut body = serde_json::json!({});
            if let Some(g) = grace_seconds {
                body["grace_seconds"] = g.into();
            }
            let json = api
                .send_json(api.post(&format!("admin/api-keys/{id}/rotate")).json(&body))
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

/// Convert a duration string like `30s`, `45m`, `24h`, `7d` into an RFC 3339
/// timestamp `now + duration`. Returns an error on malformed input.
fn duration_to_rfc3339(s: &str) -> Result<String> {
    let secs = parse_duration_secs(s)?;
    let when = Utc::now() + chrono::Duration::seconds(secs as i64);
    Ok(when.to_rfc3339())
}

fn parse_duration_secs(s: &str) -> Result<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty duration"));
    }
    let (num_part, unit) = trimmed.split_at(
        trimmed
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| anyhow!("duration must have a unit suffix (s/m/h/d): {trimmed}"))?,
    );
    if num_part.is_empty() {
        return Err(anyhow!("duration is missing a numeric part: {trimmed}"));
    }
    let n: u64 = num_part
        .parse()
        .map_err(|_| anyhow!("duration number must be a non-negative integer: {num_part}"))?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => {
            return Err(anyhow!(
                "unknown duration unit `{unit}` — expected one of s, m, h, d"
            ))
        }
    };
    n.checked_mul(multiplier)
        .ok_or_else(|| anyhow!("duration overflow: {trimmed}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_seconds() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("45m").unwrap(), 45 * 60);
        assert_eq!(parse_duration_secs("24h").unwrap(), 24 * 3600);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86400);
        assert_eq!(parse_duration_secs("0m").unwrap(), 0);
    }

    #[test]
    fn parse_duration_rejects_bad_input() {
        assert!(parse_duration_secs("").is_err());
        assert!(parse_duration_secs("30").is_err()); // missing unit
        assert!(parse_duration_secs("abc").is_err());
        assert!(parse_duration_secs("30x").is_err()); // unknown unit
        assert!(parse_duration_secs("-5m").is_err()); // negative
        assert!(parse_duration_secs("m").is_err()); // missing number
    }

    #[test]
    fn duration_to_rfc3339_is_in_the_future() {
        let before = Utc::now();
        let out = duration_to_rfc3339("1h").unwrap();
        let parsed: chrono::DateTime<chrono::Utc> = out.parse().unwrap();
        assert!(parsed > before);
        // ~1 hour +/- a few seconds for test clock drift
        let delta = (parsed - before).num_seconds();
        assert!((3590..=3610).contains(&delta), "delta was {delta}");
    }

    #[test]
    fn admin_cmd_variants_compile() {
        let _mint = ApiKeysCmd::Mint {
            email: "a@b.com".into(),
            role: "operator".into(),
            tenant_id: None,
            agent_scope: Some("agent-x".into()),
            expires_in: Some("24h".into()),
            expires_at: None,
            ip_allow: vec!["10.0.0.0/8".into()],
            scope_features: vec!["read_only".into()],
        };
        let _list = ApiKeysCmd::List;
        let _revoke = ApiKeysCmd::Revoke {
            id: "k-1".into(),
            yes: true,
        };
        let _rotate = ApiKeysCmd::Rotate {
            id: "k-1".into(),
            grace_seconds: Some(3600),
        };
        let _top = AdminCmd::ApiKeys { cmd: _list };

        // `admin idp refresh-jwks --tenant <uuid>` surface.
        let _refresh = IdpCmd::RefreshJwks {
            tenant: "00000000-0000-0000-0000-000000000001".into(),
        };
        let _idp = AdminCmd::Idp { cmd: _refresh };

        // S2-A05-admin — approval-keys subcommand surface.
        let _mint = ApprovalKeysCmd::Mint {
            tenant: "00000000-0000-0000-0000-000000000002".into(),
        };
        let _list = ApprovalKeysCmd::List {
            tenant: "00000000-0000-0000-0000-000000000002".into(),
        };
        let _rotate = ApprovalKeysCmd::Rotate {
            tenant: "00000000-0000-0000-0000-000000000002".into(),
        };
        let _revoke = ApprovalKeysCmd::Revoke {
            tenant: "00000000-0000-0000-0000-000000000002".into(),
            key_id: "00000000-0000-0000-0000-000000000003".into(),
            reason: Some("incident-2026-05-30".into()),
        };
        let _ak = AdminCmd::ApprovalKeys { cmd: _mint };
    }
}
