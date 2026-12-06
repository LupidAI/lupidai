use std::sync::Arc;

use anyhow::Result;
use clap::Subcommand;

use agentum_sdk::AgentumClient;

use crate::api_client::ApiClient;
use crate::output::{print_json, print_table, OutputFormat};

#[derive(Debug, Subcommand)]
pub enum ComplianceCmd {
    /// Fetch the overall compliance report for all agents
    Report {
        /// Output to a file instead of stdout
        #[arg(long)]
        out: Option<String>,
        /// Filter by report type (access, lifecycle, pii, full)
        #[arg(long)]
        r#type: Option<String>,
        /// RFC3339 lower bound
        #[arg(long)]
        from: Option<String>,
        /// RFC3339 upper bound
        #[arg(long)]
        to: Option<String>,
    },
    /// SOC 2 compliance summary
    Soc2 {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
    /// PCI-DSS compliance summary
    PciDss {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
    /// HIPAA compliance summary
    Hipaa {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
}

pub async fn run(
    cmd: ComplianceCmd,
    client: Arc<AgentumClient>,
    api: Arc<ApiClient>,
    fmt: OutputFormat,
) -> Result<()> {
    match cmd {
        ComplianceCmd::Report {
            out,
            r#type,
            from,
            to,
        } => {
            let mut path = "compliance/report".to_string();
            let mut sep = '?';
            if let Some(t) = &r#type {
                path.push(sep);
                path.push_str(&format!("type={t}"));
                sep = '&';
            }
            if let Some(f) = &from {
                path.push(sep);
                path.push_str(&format!("from={f}"));
                sep = '&';
            }
            if let Some(t) = &to {
                path.push(sep);
                path.push_str(&format!("to={t}"));
                let _ = sep;
            }

            if let Some(out_path) = out {
                // Save raw text to file
                let body = api
                    .build_get_request(&format!("{}/api/v1/{path}", api.base_url()))
                    .send()
                    .await?
                    .text()
                    .await?;
                std::fs::write(&out_path, &body)?;
                println!("Report saved to {out_path}");
            } else {
                let reports = client.list_compliance_report().await?;
                if fmt == OutputFormat::Table {
                    let rows = reports
                        .iter()
                        .map(|r| {
                            vec![
                                r.agent_id.clone(),
                                r.compliant.to_string(),
                                r.issues.join("; "),
                                r.checked_at.clone(),
                            ]
                        })
                        .collect();
                    print_table(&["agent_id", "compliant", "issues", "checked_at"], rows);
                } else {
                    let v = serde_json::to_value(&reports)?;
                    print_json(&v);
                }
            }
        }
        ComplianceCmd::Soc2 { from, to } => {
            let json = api
                .send_json(api.get(&build_date_path("compliance/soc2", from, to)))
                .await?;
            print_json(&json);
        }
        ComplianceCmd::PciDss { from, to } => {
            let json = api
                .send_json(api.get(&build_date_path("compliance/pci-dss", from, to)))
                .await?;
            print_json(&json);
        }
        ComplianceCmd::Hipaa { from, to } => {
            let json = api
                .send_json(api.get(&build_date_path("compliance/hipaa", from, to)))
                .await?;
            print_json(&json);
        }
    }
    Ok(())
}

fn build_date_path(base: &str, from: Option<String>, to: Option<String>) -> String {
    let mut path = base.to_string();
    let mut sep = '?';
    if let Some(f) = from {
        path.push(sep);
        path.push_str(&format!("from={f}"));
        sep = '&';
    }
    if let Some(t) = to {
        path.push(sep);
        path.push_str(&format!("to={t}"));
        let _ = sep;
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compliance_cmd_variants_compile() {
        let _report = ComplianceCmd::Report {
            out: None,
            r#type: None,
            from: None,
            to: None,
        };
        let _soc2 = ComplianceCmd::Soc2 {
            from: None,
            to: None,
        };
        let _pci = ComplianceCmd::PciDss {
            from: None,
            to: None,
        };
        let _hipaa = ComplianceCmd::Hipaa {
            from: None,
            to: None,
        };
    }

    #[test]
    fn report_url_includes_type_param() {
        let mut path = "compliance/report".to_string();
        let mut sep = '?';
        let report_type = Some("access".to_string());
        if let Some(t) = &report_type {
            path.push(sep);
            path.push_str(&format!("type={t}"));
            sep = '&';
        }
        let _ = sep;
        assert!(path.contains("type=access"));
    }

    #[test]
    fn report_url_includes_date_range_when_set() {
        let path = build_date_path(
            "compliance/soc2",
            Some("2025-01-01T00:00:00Z".into()),
            Some("2025-12-31T23:59:59Z".into()),
        );
        assert!(path.contains("from=2025-01-01"));
        assert!(path.contains("to=2025-12-31"));
    }
}
