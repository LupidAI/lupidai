use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum TenantCmd {
    /// List all tenants (SuperAdmin only)
    List {
        #[arg(long, default_value = "100")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
    },
    /// Create a new tenant (SuperAdmin only)
    Create {
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "free", value_parser = ["free", "pro", "enterprise"])]
        tier: String,
    },
    /// Get details for a specific tenant
    Get { tenant_id: String },
    /// Update tenant metadata (SuperAdmin only)
    Update {
        tenant_id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, value_parser = ["free", "pro", "enterprise"])]
        tier: Option<String>,
    },
}

pub async fn run(cmd: TenantCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        TenantCmd::List { limit, offset } => {
            let json = api
                .send_json(api.get(&format!("tenants?limit={limit}&offset={offset}")))
                .await?;
            let tenants = json["tenants"]
                .as_array()
                .cloned()
                .or_else(|| json.as_array().cloned())
                .unwrap_or_default();
            if tenants.is_empty() {
                println!("No tenants found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = tenants
                    .iter()
                    .map(|t| {
                        vec![
                            t["tenant_id"].as_str().unwrap_or("").to_string(),
                            t["name"].as_str().unwrap_or("").to_string(),
                            t["tier"].as_str().unwrap_or("").to_string(),
                            t["created_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(&["tenant_id", "name", "tier", "created_at"], rows);
            } else {
                print_json(&json);
            }
        }
        TenantCmd::Create { name, tier } => {
            let body = serde_json::json!({ "name": name, "tier": tier });
            let json = api.send_json(api.post("tenants").json(&body)).await?;
            print_json(&json);
        }
        TenantCmd::Get { tenant_id } => {
            let json = api
                .send_json(api.get(&format!("tenants/{tenant_id}")))
                .await?;
            print_json(&json);
        }
        TenantCmd::Update {
            tenant_id,
            name,
            tier,
        } => {
            let mut body = serde_json::json!({});
            if let Some(n) = name {
                body["name"] = n.into();
            }
            if let Some(t) = tier {
                body["tier"] = t.into();
            }
            let json = api
                .send_json(api.put(&format!("tenants/{tenant_id}")).json(&body))
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_cmd_variants_compile() {
        let _list = TenantCmd::List {
            limit: 100,
            offset: 0,
        };
        let _create = TenantCmd::Create {
            name: "acme".into(),
            tier: "pro".into(),
        };
        let _get = TenantCmd::Get {
            tenant_id: "t-1".into(),
        };
        let _update = TenantCmd::Update {
            tenant_id: "t-1".into(),
            name: None,
            tier: None,
        };
    }
}
