use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum SuperAdminCmd {
    /// Platform-wide overview metrics
    Overview,
    /// List all tenants (superadmin view)
    TenantList {
        #[arg(long, default_value = "100")]
        limit: u32,
        #[arg(long, default_value = "0")]
        offset: u32,
    },
    /// Get detailed view of a specific tenant
    TenantGet { tenant_id: String },
    /// List operators belonging to a tenant
    TenantOperators { tenant_id: String },
    /// List agents belonging to a tenant
    TenantAgents { tenant_id: String },
    /// List sessions for a tenant
    TenantSessions { tenant_id: String },
    /// List alerts for a tenant
    TenantAlerts { tenant_id: String },
    /// Fetch audit log for a tenant
    TenantAudit {
        tenant_id: String,
        #[arg(long, default_value = "100")]
        limit: u32,
    },
    /// Create an operator under a specific tenant
    TenantCreateOperator {
        tenant_id: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        full_name: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "operator", value_parser = ["viewer", "operator", "admin"])]
        role: String,
    },
}

pub async fn run(cmd: SuperAdminCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        SuperAdminCmd::Overview => {
            let json = api.send_json(api.get("superadmin/overview")).await?;
            if fmt == OutputFormat::Table {
                // Print key-value pairs from the overview object
                if let Some(obj) = json.as_object() {
                    let rows: Vec<Vec<String>> = obj
                        .iter()
                        .map(|(k, v)| vec![k.clone(), v.to_string()])
                        .collect();
                    print_table(&["metric", "value"], rows);
                } else {
                    print_json(&json);
                }
            } else {
                print_json(&json);
            }
        }
        SuperAdminCmd::TenantList { limit, offset } => {
            let json = api
                .send_json(api.get(&format!("superadmin/tenants?limit={limit}&offset={offset}")))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantGet { tenant_id } => {
            let json = api
                .send_json(api.get(&format!("superadmin/tenants/{tenant_id}")))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantOperators { tenant_id } => {
            let json = api
                .send_json(api.get(&format!("superadmin/tenants/{tenant_id}/operators")))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantAgents { tenant_id } => {
            let json = api
                .send_json(api.get(&format!("superadmin/tenants/{tenant_id}/agents")))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantSessions { tenant_id } => {
            let json = api
                .send_json(api.get(&format!("superadmin/tenants/{tenant_id}/sessions")))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantAlerts { tenant_id } => {
            let json = api
                .send_json(api.get(&format!("superadmin/tenants/{tenant_id}/alerts")))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantAudit { tenant_id, limit } => {
            let json = api
                .send_json(api.get(&format!(
                    "superadmin/tenants/{tenant_id}/audit?limit={limit}"
                )))
                .await?;
            print_json(&json);
        }
        SuperAdminCmd::TenantCreateOperator {
            tenant_id,
            email,
            full_name,
            password,
            role,
        } => {
            let body = serde_json::json!({
                "email": email,
                "full_name": full_name,
                "password": password,
                "role": role,
            });
            let json = api
                .send_json(
                    api.post(&format!("superadmin/tenants/{tenant_id}/operators"))
                        .json(&body),
                )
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
    fn superadmin_cmd_variants_compile() {
        let _overview = SuperAdminCmd::Overview;
        let _list = SuperAdminCmd::TenantList {
            limit: 100,
            offset: 0,
        };
        let _get = SuperAdminCmd::TenantGet {
            tenant_id: "t-1".into(),
        };
        let _ops = SuperAdminCmd::TenantOperators {
            tenant_id: "t-1".into(),
        };
        let _agents = SuperAdminCmd::TenantAgents {
            tenant_id: "t-1".into(),
        };
        let _sessions = SuperAdminCmd::TenantSessions {
            tenant_id: "t-1".into(),
        };
        let _alerts = SuperAdminCmd::TenantAlerts {
            tenant_id: "t-1".into(),
        };
        let _audit = SuperAdminCmd::TenantAudit {
            tenant_id: "t-1".into(),
            limit: 100,
        };
        let _create_op = SuperAdminCmd::TenantCreateOperator {
            tenant_id: "t-1".into(),
            email: "a@b.com".into(),
            full_name: "Alice".into(),
            password: "secret".into(),
            role: "operator".into(),
        };
    }
}
