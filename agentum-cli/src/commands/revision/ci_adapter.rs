//! S2-G01 — per-CI environment-variable probes for `lupid revision push`.
//!
//! Each adapter reads its CI system's documented env vars and returns a
//! [`CiProvenance`] payload. Adapters are best-effort:
//!
//! * `source_commit_sha` is the only required field — if the CI is detected
//!   but the SHA is missing, the adapter still returns a populated
//!   provenance (with an empty SHA) so the caller can surface the error
//!   uniformly.
//! * Every other field is optional. A schema drift in any individual
//!   variable (e.g. GitLab renames `CI_MERGE_REQUEST_PROJECT_URL`) must NOT
//!   break the push.
//!
//! Probe order for `auto`: GitHub → GitLab → Bitbucket → Jenkins. First
//! match wins. `manual` skips all probes.

use serde::{Deserialize, Serialize};

/// Supported CI source systems for revision provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceSystem {
    Github,
    Gitlab,
    Bitbucket,
    Jenkins,
    /// No CI — the operator is pushing from a developer laptop and accepts
    /// that provenance fields will be sparse.
    Manual,
}

impl SourceSystem {
    /// Wire-format identifier sent to the server. Server treats this as
    /// opaque — no archetype is special-cased.
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            SourceSystem::Github => "github",
            SourceSystem::Gitlab => "gitlab",
            SourceSystem::Bitbucket => "bitbucket",
            SourceSystem::Jenkins => "jenkins",
            SourceSystem::Manual => "manual",
        }
    }
}

impl std::str::FromStr for SourceSystem {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "github" => Ok(SourceSystem::Github),
            "gitlab" => Ok(SourceSystem::Gitlab),
            "bitbucket" => Ok(SourceSystem::Bitbucket),
            "jenkins" => Ok(SourceSystem::Jenkins),
            "manual" => Ok(SourceSystem::Manual),
            other => Err(format!(
                "unknown source-system {other:?} (expected one of: \
                 auto|github|gitlab|bitbucket|jenkins|manual)"
            )),
        }
    }
}

/// CI provenance captured from the runtime environment.
///
/// Sent verbatim as part of the `POST /api/v1/revisions` wire payload.
/// `source_commit_sha` is the only required field; the rest are surfaced
/// when the corresponding env var is set and dropped otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiProvenance {
    pub source_system: SourceSystem,
    pub source_commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

/// Lookup hook — all env reads route through this so tests can substitute
/// an in-memory map without touching the global process environment.
///
/// Production callers use [`process_env`]; tests construct a closure that
/// returns values from a `HashMap`.
pub trait EnvLookup {
    fn get(&self, key: &str) -> Option<String>;
}

/// Reads the live process environment via `std::env::var`. The default
/// lookup used by `probe_auto` and `provenance_for`.
pub struct ProcessEnv;

impl EnvLookup for ProcessEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// Default lookup — wraps the live process environment. Cheap to construct.
pub fn process_env() -> ProcessEnv {
    ProcessEnv
}

/// Probe the live environment in priority order and return the first
/// matched CI's provenance, or `None` if no CI is detected.
///
/// Detection markers:
/// * GitHub Actions: `GITHUB_ACTIONS` is set.
/// * GitLab CI:      `GITLAB_CI` is set.
/// * Bitbucket:      `BITBUCKET_BUILD_NUMBER` is set.
/// * Jenkins:        `JENKINS_URL` is set.
pub fn probe_auto<E: EnvLookup>(env: &E) -> Option<CiProvenance> {
    if env.get("GITHUB_ACTIONS").is_some() {
        return Some(github_provenance(env));
    }
    if env.get("GITLAB_CI").is_some() {
        return Some(gitlab_provenance(env));
    }
    if env.get("BITBUCKET_BUILD_NUMBER").is_some() {
        return Some(bitbucket_provenance(env));
    }
    if env.get("JENKINS_URL").is_some() {
        return Some(jenkins_provenance(env));
    }
    None
}

/// Resolve provenance for an explicit `--source-system` selection.
///
/// `Manual` returns a provenance with an empty SHA and no optional fields
/// populated — the caller decides whether the missing SHA is fatal.
pub fn provenance_for<E: EnvLookup>(system: SourceSystem, env: &E) -> CiProvenance {
    match system {
        SourceSystem::Github => github_provenance(env),
        SourceSystem::Gitlab => gitlab_provenance(env),
        SourceSystem::Bitbucket => bitbucket_provenance(env),
        SourceSystem::Jenkins => jenkins_provenance(env),
        SourceSystem::Manual => CiProvenance {
            source_system: SourceSystem::Manual,
            source_commit_sha: String::new(),
            pr_url: None,
            author: None,
            branch: None,
        },
    }
}

/// GitHub Actions provenance.
///
/// Env vars per <https://docs.github.com/actions/learn-github-actions/variables>.
/// `pr_url` is synthesised from `GITHUB_SERVER_URL`+`GITHUB_REPOSITORY`+
/// `GITHUB_REF_NAME` when the workflow is running on a pull-request ref.
pub fn github_provenance<E: EnvLookup>(env: &E) -> CiProvenance {
    let server = env.get("GITHUB_SERVER_URL");
    let repo = env.get("GITHUB_REPOSITORY");
    let ref_name = env.get("GITHUB_REF_NAME");
    // Only synthesise a PR URL when the workflow is on a pull-request ref
    // (`<num>/merge`). Otherwise return the repository URL — the server
    // treats `pr_url` as opaque metadata.
    let pr_url = match (server.as_deref(), repo.as_deref(), ref_name.as_deref()) {
        (Some(s), Some(r), Some(rf)) if rf.ends_with("/merge") => {
            let num = rf.trim_end_matches("/merge");
            Some(format!("{s}/{r}/pull/{num}"))
        }
        (Some(s), Some(r), _) => Some(format!("{s}/{r}")),
        _ => None,
    };
    CiProvenance {
        source_system: SourceSystem::Github,
        source_commit_sha: env.get("GITHUB_SHA").unwrap_or_default(),
        pr_url,
        author: env.get("GITHUB_ACTOR"),
        branch: ref_name,
    }
}

/// GitLab CI provenance.
///
/// Env vars per <https://docs.gitlab.com/ee/ci/variables/predefined_variables.html>.
pub fn gitlab_provenance<E: EnvLookup>(env: &E) -> CiProvenance {
    CiProvenance {
        source_system: SourceSystem::Gitlab,
        source_commit_sha: env.get("CI_COMMIT_SHA").unwrap_or_default(),
        pr_url: env
            .get("CI_MERGE_REQUEST_PROJECT_URL")
            .or_else(|| env.get("CI_PROJECT_URL")),
        author: env.get("GITLAB_USER_LOGIN"),
        branch: env.get("CI_COMMIT_REF_NAME"),
    }
}

/// Bitbucket Pipelines provenance.
///
/// Env vars per <https://support.atlassian.com/bitbucket-cloud/docs/variables-and-secrets/>.
/// `pr_url` is left unset on Bitbucket — the platform does not expose one
/// for non-PR builds and `BITBUCKET_PR_ID` is not always set inside the
/// pipeline (only when triggered by a PR build).
pub fn bitbucket_provenance<E: EnvLookup>(env: &E) -> CiProvenance {
    let workspace = env.get("BITBUCKET_WORKSPACE");
    let repo_slug = env.get("BITBUCKET_REPO_SLUG");
    let pr_id = env.get("BITBUCKET_PR_ID");
    let pr_url = match (workspace, repo_slug, pr_id) {
        (Some(w), Some(r), Some(id)) => {
            Some(format!("https://bitbucket.org/{w}/{r}/pull-requests/{id}"))
        }
        _ => None,
    };
    CiProvenance {
        source_system: SourceSystem::Bitbucket,
        source_commit_sha: env.get("BITBUCKET_COMMIT").unwrap_or_default(),
        pr_url,
        author: env.get("BITBUCKET_STEP_TRIGGERER_UUID"),
        branch: env.get("BITBUCKET_BRANCH"),
    }
}

/// Jenkins provenance.
///
/// Reads the de-facto Git-plugin variables (`GIT_COMMIT`, `BRANCH_NAME`).
/// `CHANGE_URL` is set by the multibranch / PR plugins.
pub fn jenkins_provenance<E: EnvLookup>(env: &E) -> CiProvenance {
    CiProvenance {
        source_system: SourceSystem::Jenkins,
        source_commit_sha: env.get("GIT_COMMIT").unwrap_or_default(),
        pr_url: env.get("CHANGE_URL"),
        author: env.get("BUILD_USER_ID"),
        branch: env.get("BRANCH_NAME"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// In-memory env source for tests. Avoids `std::env::set_var`, which
    /// is process-global and races every other test in the crate.
    struct MapEnv(HashMap<String, String>);

    impl MapEnv {
        fn new<const N: usize>(pairs: [(&str, &str); N]) -> Self {
            Self(
                pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
            )
        }
    }

    impl EnvLookup for MapEnv {
        fn get(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
    }

    #[test]
    fn source_system_round_trips() {
        for (s, want) in [
            ("github", SourceSystem::Github),
            ("gitlab", SourceSystem::Gitlab),
            ("bitbucket", SourceSystem::Bitbucket),
            ("jenkins", SourceSystem::Jenkins),
            ("manual", SourceSystem::Manual),
        ] {
            let parsed: SourceSystem = s.parse().expect("parse");
            assert_eq!(parsed, want);
            assert_eq!(parsed.as_wire_str(), s);
        }
    }

    #[test]
    fn source_system_rejects_unknown() {
        let err: Result<SourceSystem, _> = "circleci".parse();
        assert!(err.is_err());
    }

    #[test]
    fn probe_auto_prefers_github_when_marker_set() {
        let env = MapEnv::new([
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_SHA", "abc123"),
            ("GITHUB_REPOSITORY", "acme-inc/copilot"),
            ("GITHUB_SERVER_URL", "https://github.com"),
            ("GITHUB_REF_NAME", "main"),
            ("GITHUB_ACTOR", "alice"),
            // Decoy markers — must NOT win.
            ("GITLAB_CI", "true"),
            ("JENKINS_URL", "https://jenkins.example/"),
        ]);
        let prov = probe_auto(&env).expect("probe_auto matched");
        assert_eq!(prov.source_system, SourceSystem::Github);
        assert_eq!(prov.source_commit_sha, "abc123");
        assert_eq!(prov.author.as_deref(), Some("alice"));
        assert_eq!(prov.branch.as_deref(), Some("main"));
        assert_eq!(
            prov.pr_url.as_deref(),
            Some("https://github.com/acme-inc/copilot")
        );
    }

    #[test]
    fn probe_auto_falls_back_to_gitlab() {
        let env = MapEnv::new([
            ("GITLAB_CI", "true"),
            ("CI_COMMIT_SHA", "deadbeef"),
            ("CI_MERGE_REQUEST_PROJECT_URL", "https://gitlab.example/x/y"),
            ("GITLAB_USER_LOGIN", "bob"),
            ("CI_COMMIT_REF_NAME", "feature/x"),
        ]);
        let prov = probe_auto(&env).expect("matched gitlab");
        assert_eq!(prov.source_system, SourceSystem::Gitlab);
        assert_eq!(prov.source_commit_sha, "deadbeef");
        assert_eq!(prov.pr_url.as_deref(), Some("https://gitlab.example/x/y"));
        assert_eq!(prov.author.as_deref(), Some("bob"));
        assert_eq!(prov.branch.as_deref(), Some("feature/x"));
    }

    #[test]
    fn probe_auto_matches_bitbucket() {
        let env = MapEnv::new([
            ("BITBUCKET_BUILD_NUMBER", "42"),
            ("BITBUCKET_COMMIT", "f00ba4"),
            ("BITBUCKET_WORKSPACE", "acme"),
            ("BITBUCKET_REPO_SLUG", "copilot"),
            ("BITBUCKET_PR_ID", "17"),
            ("BITBUCKET_BRANCH", "release"),
            ("BITBUCKET_STEP_TRIGGERER_UUID", "{uuid}"),
        ]);
        let prov = probe_auto(&env).expect("matched bitbucket");
        assert_eq!(prov.source_system, SourceSystem::Bitbucket);
        assert_eq!(prov.source_commit_sha, "f00ba4");
        assert_eq!(
            prov.pr_url.as_deref(),
            Some("https://bitbucket.org/acme/copilot/pull-requests/17")
        );
        assert_eq!(prov.branch.as_deref(), Some("release"));
    }

    #[test]
    fn probe_auto_matches_jenkins() {
        let env = MapEnv::new([
            ("JENKINS_URL", "https://jenkins.example/"),
            ("GIT_COMMIT", "1234567"),
            ("CHANGE_URL", "https://jenkins.example/job/x/PR-9/"),
            ("BUILD_USER_ID", "charlie"),
            ("BRANCH_NAME", "PR-9"),
        ]);
        let prov = probe_auto(&env).expect("matched jenkins");
        assert_eq!(prov.source_system, SourceSystem::Jenkins);
        assert_eq!(prov.source_commit_sha, "1234567");
        assert_eq!(prov.author.as_deref(), Some("charlie"));
        assert_eq!(prov.branch.as_deref(), Some("PR-9"));
    }

    #[test]
    fn probe_auto_returns_none_when_no_ci_markers() {
        let env = MapEnv::new([]);
        assert!(probe_auto(&env).is_none());
    }

    #[test]
    fn manual_provenance_has_empty_sha_and_no_optionals() {
        let env = MapEnv::new([
            // None of these matter for Manual.
            ("GITHUB_ACTIONS", "true"),
            ("GIT_COMMIT", "ignored"),
        ]);
        let prov = provenance_for(SourceSystem::Manual, &env);
        assert_eq!(prov.source_system, SourceSystem::Manual);
        assert_eq!(prov.source_commit_sha, "");
        assert!(prov.pr_url.is_none());
        assert!(prov.author.is_none());
        assert!(prov.branch.is_none());
    }

    #[test]
    fn github_synthesises_pr_url_from_merge_ref() {
        let env = MapEnv::new([
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_SHA", "abc"),
            ("GITHUB_SERVER_URL", "https://github.com"),
            ("GITHUB_REPOSITORY", "org/repo"),
            ("GITHUB_REF_NAME", "42/merge"),
        ]);
        let prov = github_provenance(&env);
        assert_eq!(
            prov.pr_url.as_deref(),
            Some("https://github.com/org/repo/pull/42")
        );
    }

    #[test]
    fn github_missing_optionals_does_not_panic() {
        // Only the GITHUB_ACTIONS marker is set; SHA + everything else
        // missing — should still produce a populated provenance with an
        // empty SHA, no error path. Important: the CI adapter is best-
        // effort and never panics on missing optional fields.
        let env = MapEnv::new([("GITHUB_ACTIONS", "true")]);
        let prov = github_provenance(&env);
        assert_eq!(prov.source_system, SourceSystem::Github);
        assert_eq!(prov.source_commit_sha, "");
        assert!(prov.author.is_none());
        assert!(prov.branch.is_none());
    }

    #[test]
    fn provenance_serialises_to_expected_keys() {
        let prov = CiProvenance {
            source_system: SourceSystem::Github,
            source_commit_sha: "abc".into(),
            pr_url: Some("https://example".into()),
            author: Some("a".into()),
            branch: Some("main".into()),
        };
        let json = serde_json::to_value(&prov).unwrap();
        assert_eq!(json["source_system"], "github");
        assert_eq!(json["source_commit_sha"], "abc");
        assert_eq!(json["pr_url"], "https://example");
        assert_eq!(json["author"], "a");
        assert_eq!(json["branch"], "main");
    }

    #[test]
    fn provenance_omits_none_optionals_in_serialisation() {
        let prov = CiProvenance {
            source_system: SourceSystem::Manual,
            source_commit_sha: String::new(),
            pr_url: None,
            author: None,
            branch: None,
        };
        let v = serde_json::to_value(&prov).unwrap();
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("pr_url"));
        assert!(!obj.contains_key("author"));
        assert!(!obj.contains_key("branch"));
    }
}
