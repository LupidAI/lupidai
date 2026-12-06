//! R08/R09 (issues #8, #9) — endpoint-engine version strings.
//!
//! Engine bundles are named `agentum-engine-<version>-linux-<arch>.tar.gz`
//! and engines report `<version>` in every heartbeat. Versions look like
//! SemVer with optional build metadata (`2.1.0`, `2.1.0-rc.1`,
//! `2.1.0+g1a2b3c4`). Central picks the newest bundle and compares a device
//! against a project's target / minimum version, so both planes need ONE
//! ordering — it lives here (neutral crate, pure).
//!
//! Ordering: numeric `major.minor.patch` (missing parts = 0), then a release
//! sorts after any pre-release of the same core (`2.1.0 > 2.1.0-rc.1`),
//! pre-releases compare identifier by identifier (numeric < alphanumeric,
//! numbers numerically). Build metadata (`+…`) is ignored for ordering.

use std::cmp::Ordering;

/// Supported bundle platforms.
pub const PLATFORMS: [&str; 2] = ["linux-x86_64", "linux-aarch64"];

/// A parsed engine version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineVersion {
    pub core: [u64; 3],
    pub pre: Vec<String>,
    pub build: Option<String>,
    raw: String,
}

impl EngineVersion {
    /// Parse a version. Leading `v` is accepted. `None` for anything that is
    /// not `N[.N[.N]][-pre][+build]` with a non-empty numeric core.
    pub fn parse(s: &str) -> Option<Self> {
        let raw = s.trim();
        let t = raw.strip_prefix('v').unwrap_or(raw);
        if t.is_empty() || t.len() > 128 {
            return None;
        }
        let (rest, build) = match t.split_once('+') {
            Some((a, b)) if !b.is_empty() && valid_ident_chars(b) => (a, Some(b.to_string())),
            Some(_) => return None,
            None => (t, None),
        };
        let (core_s, pre_s) = match rest.split_once('-') {
            Some((a, b)) if !b.is_empty() && valid_ident_chars(b) => (a, Some(b)),
            Some(_) => return None,
            None => (rest, None),
        };
        let mut core = [0u64; 3];
        let parts: Vec<&str> = core_s.split('.').collect();
        if parts.is_empty() || parts.len() > 3 {
            return None;
        }
        for (i, p) in parts.iter().enumerate() {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            core[i] = p.parse().ok()?;
        }
        let pre = pre_s
            .map(|p| p.split('.').map(str::to_string).collect())
            .unwrap_or_default();
        Some(Self {
            core,
            pre,
            build,
            raw: raw.to_string(),
        })
    }

    /// The string as given (trimmed).
    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

fn valid_ident_chars(s: &str) -> bool {
    s.split('.')
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn cmp_pre(a: &[String], b: &[String]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b.iter()) {
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

impl Ord for EngineVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| cmp_pre(&self.pre, &other.pre))
    }
}

impl PartialOrd for EngineVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `agentum-engine-<version>-<platform>.tar.gz` for a supported platform.
pub fn bundle_file_name(version: &str, platform: &str) -> String {
    format!("agentum-engine-{version}-{platform}.tar.gz")
}

/// Inverse of [`bundle_file_name`]: `(version, platform)` when `name` is a
/// well-formed bundle file name for a supported platform.
pub fn parse_bundle_file_name(name: &str) -> Option<(EngineVersion, &'static str)> {
    let stem = name
        .strip_prefix("agentum-engine-")?
        .strip_suffix(".tar.gz")?;
    for p in PLATFORMS {
        if let Some(v) = stem.strip_suffix(p).and_then(|s| s.strip_suffix('-')) {
            return EngineVersion::parse(v).map(|ver| (ver, p));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> EngineVersion {
        EngineVersion::parse(s).unwrap()
    }

    #[test]
    fn ordering() {
        assert!(v("2.1.0") > v("2.0.9"));
        assert!(v("2.10.0") > v("2.9.0"));
        assert!(v("2.1.0") > v("2.1.0-rc.1"));
        assert!(v("2.1.0-rc.2") > v("2.1.0-rc.1"));
        assert!(v("2.1.0-rc.10") > v("2.1.0-rc.9"));
        assert!(v("2.1.0-beta") > v("2.1.0-alpha"));
        assert!(v("2.1.0-1") < v("2.1.0-alpha"));
        assert_eq!(v("2.1.0+gabc").cmp(&v("2.1.0+gdef")), Ordering::Equal);
        assert_eq!(v("v2.1").cmp(&v("2.1.0")), Ordering::Equal);
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "", "x", "2..1", "2.1.0.4", "2.1.0-", "2.1.0+", "-1", "2.a.0", "2.1.0 rc",
        ] {
            assert!(EngineVersion::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bundle_names_round_trip() {
        let n = bundle_file_name("2.1.0+g1a2b3c4", "linux-aarch64");
        assert_eq!(n, "agentum-engine-2.1.0+g1a2b3c4-linux-aarch64.tar.gz");
        let (ver, p) = parse_bundle_file_name(&n).unwrap();
        assert_eq!(ver.as_str(), "2.1.0+g1a2b3c4");
        assert_eq!(p, "linux-aarch64");
        assert!(parse_bundle_file_name("agentum-engine-2.1.0-linux-riscv64.tar.gz").is_none());
        assert!(parse_bundle_file_name("agentum-engine-../x-linux-x86_64.tar.gz").is_none());
        assert!(parse_bundle_file_name("evil.tar.gz").is_none());
    }
}
