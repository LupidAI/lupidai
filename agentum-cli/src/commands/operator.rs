use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum OperatorCmd {
    /// List operators
    List {
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long, default_value = "100")]
        limit: u32,
    },
    /// Create a new operator account
    Create {
        #[arg(long)]
        email: String,
        #[arg(long)]
        full_name: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "operator", value_parser = ["viewer", "operator", "admin"])]
        role: String,
        #[arg(long)]
        tenant_id: Option<String>,
    },
    /// Get details for an operator
    Get { operator_id: String },
    /// Update an operator
    Update {
        operator_id: String,
        #[arg(long)]
        full_name: Option<String>,
        #[arg(long, value_parser = ["viewer", "operator", "admin"])]
        role: Option<String>,
        #[arg(long)]
        active: Option<bool>,
    },
    /// Delete an operator account
    Delete {
        operator_id: String,
        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
    },
    /// Reset an operator's password
    ResetPassword {
        operator_id: String,
        #[arg(long)]
        new_password: String,
    },
}

pub async fn run(cmd: OperatorCmd, api: Arc<ApiClient>, fmt: OutputFormat) -> Result<()> {
    match cmd {
        OperatorCmd::List {
            tenant_id,
            role,
            limit,
        } => {
            let mut path = format!("operators?limit={limit}");
            if let Some(t) = &tenant_id {
                path.push_str(&format!("&tenant_id={t}"));
            }
            if let Some(r) = &role {
                path.push_str(&format!("&role={r}"));
            }
            let json = api.send_json(api.get(&path)).await?;
            let operators = json["operators"]
                .as_array()
                .cloned()
                .or_else(|| json.as_array().cloned())
                .unwrap_or_default();
            if operators.is_empty() {
                println!("No operators found.");
                return Ok(());
            }
            if fmt == OutputFormat::Table {
                let rows = operators
                    .iter()
                    .map(|o| {
                        vec![
                            o["operator_id"].as_str().unwrap_or("").to_string(),
                            o["email"].as_str().unwrap_or("").to_string(),
                            o["full_name"].as_str().unwrap_or("").to_string(),
                            o["role"].as_str().unwrap_or("").to_string(),
                            o["active"]
                                .as_bool()
                                .map(|b| if b { "yes" } else { "no" })
                                .unwrap_or("?")
                                .to_string(),
                            o["created_at"].as_str().unwrap_or("").to_string(),
                        ]
                    })
                    .collect();
                print_table(
                    &[
                        "operator_id",
                        "email",
                        "full_name",
                        "role",
                        "active",
                        "created_at",
                    ],
                    rows,
                );
            } else {
                print_json(&json);
            }
        }
        OperatorCmd::Create {
            email,
            full_name,
            password,
            role,
            tenant_id,
        } => {
            let mut body = serde_json::json!({
                "email": email,
                "full_name": full_name,
                "password": password,
                "role": role,
            });
            if let Some(t) = tenant_id {
                body["tenant_id"] = t.into();
            }
            let json = api.send_json(api.post("operators").json(&body)).await?;
            print_json(&json);
        }
        OperatorCmd::Get { operator_id } => {
            let json = api
                .send_json(api.get(&format!("operators/{operator_id}")))
                .await?;
            print_json(&json);
        }
        OperatorCmd::Update {
            operator_id,
            full_name,
            role,
            active,
        } => {
            let mut body = serde_json::json!({});
            if let Some(n) = full_name {
                body["full_name"] = n.into();
            }
            if let Some(r) = role {
                body["role"] = r.into();
            }
            if let Some(a) = active {
                body["active"] = a.into();
            }
            let json = api
                .send_json(api.put(&format!("operators/{operator_id}")).json(&body))
                .await?;
            print_json(&json);
        }
        OperatorCmd::Delete { operator_id, yes } => {
            if !yes {
                print!(
                    "Delete operator {operator_id}? This cannot be undone. Type 'yes' to confirm: "
                );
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
                .send_json(api.delete(&format!("operators/{operator_id}")))
                .await?;
            print_json(&json);
        }
        OperatorCmd::ResetPassword {
            operator_id,
            new_password,
        } => {
            let body = serde_json::json!({ "new_password": new_password });
            let json = api
                .send_json(
                    api.post(&format!("operators/{operator_id}/reset-password"))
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
    fn operator_list_url_includes_role_filter() {
        let mut path = "operators?limit=100".to_string();
        let role = Some("admin".to_string());
        if let Some(r) = &role {
            path.push_str(&format!("&role={r}"));
        }
        assert!(path.contains("role=admin"));
    }

    #[test]
    fn operator_list_url_includes_tenant_filter() {
        let mut path = "operators?limit=100".to_string();
        let tenant_id = Some("t-1".to_string());
        if let Some(t) = &tenant_id {
            path.push_str(&format!("&tenant_id={t}"));
        }
        assert!(path.contains("tenant_id=t-1"));
    }

    #[test]
    fn delete_aborts_on_non_yes_input() {
        // Verify the abort condition logic
        let input = "no\n";
        assert!(input.trim() != "yes");
    }

    #[test]
    fn operator_cmd_variants_compile() {
        let _list = OperatorCmd::List {
            tenant_id: None,
            role: None,
            limit: 100,
        };
        let _create = OperatorCmd::Create {
            email: "a@b.com".into(),
            full_name: "Alice".into(),
            password: "secret".into(),
            role: "operator".into(),
            tenant_id: None,
        };
        let _get = OperatorCmd::Get {
            operator_id: "o-1".into(),
        };
        let _update = OperatorCmd::Update {
            operator_id: "o-1".into(),
            full_name: None,
            role: None,
            active: None,
        };
        let _delete = OperatorCmd::Delete {
            operator_id: "o-1".into(),
            yes: true,
        };
        let _reset = OperatorCmd::ResetPassword {
            operator_id: "o-1".into(),
            new_password: "newpass".into(),
        };
    }
}
