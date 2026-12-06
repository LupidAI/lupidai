//! Linux cgroup-v2 path resolution for Shield's BPF/netfilter targets.
//!
//! Split from `platform/linux.rs` during the Option-A module-hygiene
//! refactor. Behavior unchanged.

/// Pick the right cgroup-v2 path for Shield to attach BPF programs and
/// install netfilter rules against.
///
/// Precedence (matches systemd cgroup delegation contract):
/// 1. `AGENTUM__CGROUP_PATH` env var — explicit operator override.
/// 2. `/sys/fs/cgroup/system.slice/agentum-shield.service` — present
///    when Shield is running under systemd (the unit file sets
///    `Delegate=yes`).
/// 3. `/proc/self/cgroup` parent of the current process — lets Shield
///    install into its own delegated subtree regardless of the service
///    name.
/// 4. `/sys/fs/cgroup/agentum` — legacy fallback, for non-systemd hosts
///    and for the dev `scripts/intercept.sh` path that creates the
///    directory directly.
pub fn shield_cgroup_path() -> std::path::PathBuf {
    use std::path::{Path, PathBuf};

    if let Ok(p) = std::env::var("AGENTUM__CGROUP_PATH") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }

    let systemd_service = Path::new("/sys/fs/cgroup/system.slice/agentum-shield.service");
    if systemd_service.exists() {
        return systemd_service.to_path_buf();
    }

    // /proc/self/cgroup on cgroup v2 is a single line "0::<path>".
    if let Ok(content) = std::fs::read_to_string("/proc/self/cgroup") {
        if let Some(rel) = content.lines().find_map(|l| l.strip_prefix("0::")) {
            let abs = PathBuf::from("/sys/fs/cgroup").join(rel.trim().trim_start_matches('/'));
            if abs.exists() {
                return abs;
            }
        }
    }

    PathBuf::from("/sys/fs/cgroup/agentum")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_cgroup_path_respects_env_override() {
        let _env_lock = crate::test_env::lock();
        // SAFETY: the test sets a temporary env var that is cleaned up
        // immediately. Not thread-safe across parallel tests; runner serializes.
        std::env::set_var("AGENTUM__CGROUP_PATH", "/tmp/nonexistent-cgroup");
        assert_eq!(
            shield_cgroup_path().to_str().unwrap(),
            "/tmp/nonexistent-cgroup"
        );
        std::env::remove_var("AGENTUM__CGROUP_PATH");
    }
}
