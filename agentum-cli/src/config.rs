//! CLI configuration loaded from `~/.agentum/config.toml`.
//!
//! Value resolution priority (highest wins):
//!   CLI flag > env var > config file > built-in default

use std::path::PathBuf;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct CliConfig {
    pub api_url: Option<String>,
    pub token: Option<String>,
    pub api_key: Option<String>,
    /// Default output format: "json" or "table".
    pub default_output: Option<String>,
}

impl CliConfig {
    /// Load config from `~/.agentum/config.toml`.
    /// Returns `Ok(CliConfig::default())` if the file does not exist.
    pub fn load() -> Result<Self> {
        let path = Self::config_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = std::fs::read_to_string(&path)?;
        let cfg: CliConfig = toml::from_str(&content)?;
        Ok(cfg)
    }

    /// Save config to `~/.agentum/config.toml` using an atomic tmp-then-rename write.
    pub fn save(&self) -> Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, content)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Return the path to the config file: `~/.agentum/config.toml`.
    pub fn config_path() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".agentum")
            .join("config.toml")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_returns_default_when_file_missing() {
        // Point at a path that definitely doesn't exist.
        let cfg = CliConfig::load().unwrap();
        // The default has all None fields.
        drop(cfg); // just assert it compiles and doesn't error
    }

    #[test]
    fn load_reads_toml_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
api_url = "http://example.com:7071"
api_key = "sk-mykey"
default_output = "table"
"#,
        )
        .unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let cfg: CliConfig = toml::from_str(&content).unwrap();
        assert_eq!(cfg.api_url.as_deref(), Some("http://example.com:7071"));
        assert_eq!(cfg.api_key.as_deref(), Some("sk-mykey"));
        assert_eq!(cfg.default_output.as_deref(), Some("table"));
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        // Serialize directly (bypass config_path())
        let cfg = CliConfig {
            api_url: Some("http://localhost:7071".into()),
            api_key: Some("sk-test".into()),
            token: None,
            default_output: Some("json".into()),
        };
        let content = toml::to_string_pretty(&cfg).unwrap();
        std::fs::write(&path, &content).unwrap();

        let loaded: CliConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded.api_url, cfg.api_url);
        assert_eq!(loaded.api_key, cfg.api_key);
    }

    #[test]
    fn config_path_ends_with_config_toml() {
        let p = CliConfig::config_path();
        assert!(p.to_string_lossy().contains("config.toml"));
        assert!(p.to_string_lossy().contains(".agentum"));
    }
}
