//! Agent templates — reusable configurations for reproducible agent launches.
//!
//! Templates store tool permissions, budget limits, and agent purpose
//! so developers can quickly spawn standardized agent sessions.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentTemplate {
    pub name: String,
    pub purpose: String,
    pub tools: Vec<String>,
    pub budget_usd: Option<f64>,
    pub vault_secrets: Vec<String>,
}

/// Directory where templates are stored.
fn templates_dir() -> Result<PathBuf> {
    let dir = agentum_home()?.join("templates");
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn agentum_home() -> Result<PathBuf> {
    #[cfg(unix)]
    let home = std::env::var_os("HOME").map(PathBuf::from);
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    #[cfg(not(any(unix, windows)))]
    let home: Option<PathBuf> = None;

    home.map(|h| h.join(".agentum"))
        .ok_or_else(|| anyhow::anyhow!("cannot determine home directory"))
}

/// Save a template to disk.
pub fn save(template: &AgentTemplate) -> Result<PathBuf> {
    save_to(&templates_dir()?, template)
}

/// Load a template by name.
pub fn load(name: &str) -> Result<AgentTemplate> {
    load_from(&templates_dir()?, name)
}

/// List all saved templates (sorted by name).
pub fn list() -> Result<Vec<AgentTemplate>> {
    list_from(&templates_dir()?)
}

/// Delete a template by name.
pub fn delete(name: &str) -> Result<()> {
    delete_from(&templates_dir()?, name)
}

// -- Internal helpers that accept an explicit directory (testable) -----------

fn save_to(dir: &Path, template: &AgentTemplate) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", template.name));
    let json = serde_json::to_string_pretty(template)?;
    std::fs::write(&path, json)?;
    Ok(path)
}

fn load_from(dir: &Path, name: &str) -> Result<AgentTemplate> {
    let path = dir.join(format!("{name}.json"));
    let content = std::fs::read_to_string(&path)
        .with_context(|| format!("template '{}' not found at {}", name, path.display()))?;
    serde_json::from_str(&content)
        .with_context(|| format!("invalid template file: {}", path.display()))
}

fn list_from(dir: &Path) -> Result<Vec<AgentTemplate>> {
    let mut templates = Vec::new();
    if dir.exists() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "json") {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    if let Ok(tmpl) = serde_json::from_str::<AgentTemplate>(&content) {
                        templates.push(tmpl);
                    }
                }
            }
        }
    }
    templates.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(templates)
}

fn delete_from(dir: &Path, name: &str) -> Result<()> {
    let path = dir.join(format!("{name}.json"));
    std::fs::remove_file(&path).with_context(|| format!("template '{}' not found", name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let tdir = dir.path().to_path_buf();

        let tmpl = AgentTemplate {
            name: "test-backend".into(),
            purpose: "Backend API development".into(),
            tools: vec!["bash".into(), "git".into(), "read".into()],
            budget_usd: Some(5.0),
            vault_secrets: vec!["OPENAI_API_KEY=secret/openai".into()],
        };

        let path = save_to(&tdir, &tmpl).unwrap();
        assert!(path.exists());

        let loaded = load_from(&tdir, "test-backend").unwrap();
        assert_eq!(loaded.name, "test-backend");
        assert_eq!(loaded.tools.len(), 3);
        assert_eq!(loaded.budget_usd, Some(5.0));
    }

    #[test]
    fn list_templates() {
        let dir = tempfile::tempdir().unwrap();
        let tdir = dir.path().to_path_buf();

        save_to(
            &tdir,
            &AgentTemplate {
                name: "alpha".into(),
                purpose: "test".into(),
                tools: vec![],
                budget_usd: None,
                vault_secrets: vec![],
            },
        )
        .unwrap();
        save_to(
            &tdir,
            &AgentTemplate {
                name: "beta".into(),
                purpose: "test".into(),
                tools: vec![],
                budget_usd: None,
                vault_secrets: vec![],
            },
        )
        .unwrap();

        let templates = list_from(&tdir).unwrap();
        assert_eq!(templates.len(), 2);
        assert_eq!(templates[0].name, "alpha"); // sorted
    }
}
