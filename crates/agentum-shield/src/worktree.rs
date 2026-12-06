//! Git worktree management for parallel agent orchestration and diff review.
//!
//! Each agent task gets an isolated git worktree + branch, preventing
//! interference between concurrent agents and enabling clean diff review.

use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result};

/// A managed git worktree for an agent task.
pub struct AgentWorktree {
    pub branch_name: String,
    pub worktree_path: PathBuf,
}

impl AgentWorktree {
    /// Create a new worktree + branch for an agent task.
    pub fn create(task: &str, base_dir: &str) -> Result<Self> {
        let sanitized = sanitize_branch_name(task);
        let branch_name = format!("agentum/{}", sanitized);
        let worktree_path =
            PathBuf::from(base_dir).join(format!(".agentum-worktree-{}", sanitized));

        let output = Command::new("git")
            .args([
                "worktree",
                "add",
                "-b",
                &branch_name,
                worktree_path.to_str().unwrap(),
            ])
            .output()
            .context("git worktree add failed")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("git worktree add failed: {}", stderr.trim());
        }

        Ok(Self {
            branch_name,
            worktree_path,
        })
    }

    /// Get a stat summary of the diff between this branch and the base.
    pub fn diff(&self) -> Result<String> {
        let output = Command::new("git")
            .args(["diff", "HEAD", &self.branch_name, "--stat"])
            .output()
            .context("git diff failed")?;
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Discard this worktree and its branch.
    pub fn discard(&self) -> Result<()> {
        // Remove worktree
        let _ = Command::new("git")
            .args([
                "worktree",
                "remove",
                "--force",
                self.worktree_path.to_str().unwrap(),
            ])
            .output();
        // Delete branch
        let _ = Command::new("git")
            .args(["branch", "-D", &self.branch_name])
            .output();
        Ok(())
    }
}

impl Drop for AgentWorktree {
    fn drop(&mut self) {
        // Best-effort cleanup -- don't panic if cleanup fails
        let _ = Command::new("git")
            .args([
                "worktree",
                "remove",
                "--force",
                self.worktree_path.to_str().unwrap(),
            ])
            .output();
    }
}

/// Create a GitHub PR using the `gh` CLI.
pub fn create_pr(branch: &str, title: &str, body: &str) -> Result<String> {
    let output = Command::new("gh")
        .args([
            "pr", "create", "--title", title, "--body", body, "--head", branch,
        ])
        .output()
        .context("gh pr create failed -- is `gh` installed?")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("gh pr create failed: {}", stderr.trim());
    }

    let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(url)
}

fn sanitize_branch_name(task: &str) -> String {
    task.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_lowercase()
        .chars()
        .take(50)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_branch_name_works() {
        assert_eq!(sanitize_branch_name("Fix auth bug"), "fix-auth-bug");
        assert_eq!(sanitize_branch_name("Add pagination!!!"), "add-pagination");
        assert_eq!(
            sanitize_branch_name(
                "A very long task description that should be truncated at fifty characters for branch name"
            ),
            "a-very-long-task-description-that-should-be-trunca"
        );
    }
}
