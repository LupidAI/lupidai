//! Vault secret resolution for the launcher.
//!
//! Processes `--vault-secret K=V` flags by issuing ephemeral leases
//! via the gateway's vault API and injecting `agentum://SECRET/<lease_id>`
//! placeholders into the child process environment.

use std::collections::HashMap;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct IssueResponse {
    lease_id: String,
    // Other fields returned by the API
    #[allow(dead_code)]
    credential_type: Option<String>,
    #[allow(dead_code)]
    expires_at: Option<String>,
}

/// Parse `--vault-secret` entries and issue leases via the gateway API.
///
/// Returns a map of `ENV_VAR_NAME → agentum://SECRET/<lease_id>` entries
/// to be injected into the child process environment.
pub async fn resolve_vault_secrets(
    gateway: &str,
    api_key: &str,
    agent_id: &str,
    entries: &[String],
) -> Result<HashMap<String, String>> {
    if entries.is_empty() {
        return Ok(HashMap::new());
    }

    let client = reqwest::Client::new();
    let mut env_map = HashMap::new();

    for entry in entries {
        let (env_name, service_path) = entry.split_once('=').ok_or_else(|| {
            anyhow::anyhow!(
                "invalid --vault-secret format: '{}'. Expected 'ENV_NAME=secret/service_name'",
                entry
            )
        })?;

        let env_name = env_name.trim();
        let service_path = service_path.trim();

        // Extract service name from path (e.g., "secret/openai" → "openai")
        let service_name = service_path.strip_prefix("secret/").unwrap_or(service_path);

        tracing::info!(
            env = env_name,
            service = service_name,
            "Issuing vault lease for secret"
        );

        let resp = client
            .post(format!("{}/api/v1/vault/issue", gateway))
            .header("X-Api-Key", api_key)
            .json(&serde_json::json!({
                "agent_id": agent_id,
                "service_name": service_name,
            }))
            .send()
            .await
            .with_context(|| format!("failed to issue vault lease for {env_name}"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("vault lease issue failed for {env_name} ({status}): {body}");
        }

        let issue_resp: IssueResponse = resp
            .json()
            .await
            .with_context(|| format!("failed to parse vault response for {env_name}"))?;

        let placeholder = format!("agentum://SECRET/{}", issue_resp.lease_id);
        tracing::info!(
            env = env_name,
            lease_id = %issue_resp.lease_id,
            "Vault lease issued — injecting placeholder"
        );

        env_map.insert(env_name.to_string(), placeholder);
    }

    Ok(env_map)
}
