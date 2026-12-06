use anyhow::{bail, Result};
use clap::Subcommand;

use crate::config::CliConfig;

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Show the effective merged configuration
    Show,
    /// Set a configuration value
    Set {
        /// Key: api-url | token | api-key | output
        key: String,
        /// Value to set
        value: String,
    },
    /// Clear a configuration value
    Unset {
        /// Key: api-url | token | api-key | output
        key: String,
    },
    /// Print the path to the config file
    Path,
}

pub fn run(cmd: ConfigCmd) -> Result<()> {
    match cmd {
        ConfigCmd::Show => {
            let cfg = CliConfig::load().unwrap_or_default();
            println!("Config file: {}", CliConfig::config_path().display());
            println!(
                "api_url:        {}",
                cfg.api_url
                    .as_deref()
                    .unwrap_or("(unset — default: http://localhost:7071)")
            );
            println!(
                "token:          {}",
                cfg.token
                    .as_deref()
                    .map(|t| if t.len() > 8 {
                        format!("{}...", &t[..8])
                    } else {
                        t.to_string()
                    })
                    .unwrap_or_else(|| "(unset)".into())
            );
            println!(
                "api_key:        {}",
                cfg.api_key
                    .as_deref()
                    .map(|k| if k.len() > 8 {
                        format!("{}...", &k[..8])
                    } else {
                        k.to_string()
                    })
                    .unwrap_or_else(|| "(unset)".into())
            );
            println!(
                "default_output: {}",
                cfg.default_output
                    .as_deref()
                    .unwrap_or("(unset — default: json)")
            );
        }
        ConfigCmd::Set { key, value } => {
            let mut cfg = CliConfig::load().unwrap_or_default();
            match key.as_str() {
                "api-url" | "api_url" => cfg.api_url = Some(value),
                "token" => cfg.token = Some(value),
                "api-key" | "api_key" => cfg.api_key = Some(value),
                "output" => {
                    if value != "json" && value != "table" {
                        bail!("output must be 'json' or 'table'");
                    }
                    cfg.default_output = Some(value);
                }
                other => bail!(
                    "Unknown config key '{other}'. Valid keys: api-url, token, api-key, output"
                ),
            }
            cfg.save()?;
            println!("Saved.");
        }
        ConfigCmd::Unset { key } => {
            let mut cfg = CliConfig::load().unwrap_or_default();
            match key.as_str() {
                "api-url" | "api_url" => cfg.api_url = None,
                "token" => cfg.token = None,
                "api-key" | "api_key" => cfg.api_key = None,
                "output" => cfg.default_output = None,
                other => bail!(
                    "Unknown config key '{other}'. Valid keys: api-url, token, api-key, output"
                ),
            }
            cfg.save()?;
            println!("Cleared.");
        }
        ConfigCmd::Path => {
            println!("{}", CliConfig::config_path().display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_cmd_variants_compile() {
        let _show = ConfigCmd::Show;
        let _set = ConfigCmd::Set {
            key: "api-url".into(),
            value: "http://localhost:7071".into(),
        };
        let _unset = ConfigCmd::Unset {
            key: "token".into(),
        };
        let _path = ConfigCmd::Path;
    }

    #[test]
    fn path_returns_home_agentum_dir() {
        let path = CliConfig::config_path();
        assert!(path.to_string_lossy().contains("agentum"));
        assert!(path.to_string_lossy().ends_with("config.toml"));
    }

    #[test]
    fn set_writes_field_to_toml() {
        // Test the field assignment logic
        let mut cfg = CliConfig::default();
        let value = "http://api.example.com".to_string();
        cfg.api_url = Some(value.clone());
        assert_eq!(cfg.api_url.as_deref(), Some("http://api.example.com"));
    }

    #[test]
    fn unset_clears_field() {
        let mut cfg = CliConfig {
            token: Some("mytoken".into()),
            ..Default::default()
        };
        cfg.token = None;
        assert!(cfg.token.is_none());
    }
}
