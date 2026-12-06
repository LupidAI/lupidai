//! R08 (issue #8 / WS3) — engine distribution: the ONE install command and
//! the bundles it downloads.
//!
//! * `GET /engine/install.sh` — `scripts/engine-install.sh`, with central's
//!   public URL (`AGENTUM_PUBLIC_API_URL`) baked in, so an operator runs
//!   `curl -fsSL <central>/engine/install.sh | sudo sh -s -- --token <lpe1>`.
//! * `GET /engine/releases/latest/:platform[?version=V]` — the release record
//!   for `linux-x86_64` / `linux-aarch64` as `key=value` lines (`version`,
//!   `file`, `sha256`, `url`) so a POSIX-sh installer can read it.
//! * `GET /engine/releases/:version/:file` — the bundle (or its `.sha256`).
//!
//! Bundles live in `AGENTUM_ENGINE_DIST_DIR` exactly as the build script
//! writes them (`agentum-engine-<ver>-linux-<arch>.tar.gz` + `.sha256`). When
//! `AGENTUM_ENGINE_DIST_URL` is set (bundles hosted on a CDN / GitHub
//! release), the record's `url` points there and only the `.sha256` files
//! need to be in the dist dir. `{version}` in it is replaced, e.g.
//! `https://github.com/ORG/REPO/releases/download/engine-v{version}`.
//!
//! All routes are unauthenticated on purpose: the bundle holds no secrets
//! (the device's credential comes from enrolment), and the installer must
//! run before the host has any credential. Integrity comes from the SHA-256
//! the installer checks, served by the same central the token names.
//! The routes are mounted at `/engine/*` and `/api/v1/engine/*` (for ingress
//! setups that only forward `/api`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    extract::{Path as AxPath, Query},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde::Deserialize;

use agentum_core::engine_version::{bundle_file_name, parse_bundle_file_name, EngineVersion};

use crate::state::AppState;

/// The bootstrap installer, embedded at build time (single source of truth
/// in the repo; the Docker build context includes `scripts/`).
const ENGINE_INSTALL_SH: &str = include_str!("../../../../scripts/engine-install.sh");

/// Placeholder in [`ENGINE_INSTALL_SH`] replaced with central's public URL.
const CENTRAL_PLACEHOLDER: &str = "@AGENTUM_CENTRAL@";

pub fn router() -> Router<Arc<AppState>> {
    let r = Router::new()
        .route("/engine/install.sh", get(install_sh))
        .route("/engine/releases/latest/:platform", get(latest_release))
        .route("/engine/releases/:version/:file", get(release_file));
    Router::new().merge(r.clone()).nest("/api/v1", r)
}

fn dist_dir() -> Option<PathBuf> {
    agentum_core::env_non_empty("AGENTUM_ENGINE_DIST_DIR").map(PathBuf::from)
}

fn dist_url() -> Option<String> {
    agentum_core::env_non_empty("AGENTUM_ENGINE_DIST_URL")
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
}

fn text(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
        .into_response()
}

/// The installer with central's URL substituted (left as the placeholder —
/// which the script treats as "unset" — when no public URL is configured).
pub(crate) fn render_install_sh(public_url: Option<&str>) -> String {
    match public_url {
        Some(u) => ENGINE_INSTALL_SH.replace(CENTRAL_PLACEHOLDER, u),
        None => ENGINE_INSTALL_SH.to_string(),
    }
}

async fn install_sh() -> Response {
    let body = render_install_sh(crate::routes::launcher::public_api_url().as_deref());
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// One release in the dist dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Release {
    pub version: EngineVersion,
    pub file: String,
    pub sha256: String,
}

/// Parse a `<file>.sha256` body (`sha256sum` format: `<hex>  <name>`).
pub(crate) fn parse_sha256_file(body: &str) -> Option<String> {
    let hex = body.split_whitespace().next()?.to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

/// Every release for `platform` found in `dir` (one per `.tar.gz.sha256`).
pub(crate) fn scan_releases(dir: &Path, platform: &str) -> Vec<Release> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(bundle) = name.strip_suffix(".sha256") else {
            continue;
        };
        let Some((version, p)) = parse_bundle_file_name(bundle) else {
            continue;
        };
        if p != platform {
            continue;
        }
        let Some(sha256) = std::fs::read_to_string(e.path())
            .ok()
            .as_deref()
            .and_then(parse_sha256_file)
        else {
            continue;
        };
        out.push(Release {
            version,
            file: bundle.to_string(),
            sha256,
        });
    }
    out
}

/// `<base>/<file>` with `{version}` in `base` substituted.
pub(crate) fn release_url(base: &str, version: &str, file: &str) -> String {
    format!("{}/{file}", base.replace("{version}", version))
}

/// Pick `wanted` (exact string) or the newest release.
pub(crate) fn choose_release(mut all: Vec<Release>, wanted: Option<&str>) -> Option<Release> {
    match wanted {
        Some(w) => all.into_iter().find(|r| r.version.as_str() == w),
        None => {
            all.sort_by(|a, b| a.version.cmp(&b.version));
            all.pop()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct LatestQuery {
    #[serde(default)]
    pub version: Option<String>,
}

async fn latest_release(
    AxPath(platform): AxPath<String>,
    Query(q): Query<LatestQuery>,
) -> Response {
    if !agentum_core::engine_version::PLATFORMS.contains(&platform.as_str()) {
        return text(
            StatusCode::NOT_FOUND,
            format!("unsupported platform {platform}\n"),
        );
    }
    let Some(dir) = dist_dir() else {
        return text(
            StatusCode::NOT_FOUND,
            "this central has no engine releases (AGENTUM_ENGINE_DIST_DIR is not set)\n".into(),
        );
    };
    let platform_c = platform.clone();
    let all = tokio::task::spawn_blocking(move || scan_releases(&dir, &platform_c))
        .await
        .unwrap_or_default();
    let Some(rel) = choose_release(all, q.version.as_deref()) else {
        return text(
            StatusCode::NOT_FOUND,
            format!("no {platform} engine release found\n"),
        );
    };
    let url = dist_url().map(|base| release_url(&base, rel.version.as_str(), &rel.file));
    let mut body = format!(
        "version={}\nfile={}\nsha256={}\n",
        rel.version.as_str(),
        rel.file,
        rel.sha256
    );
    if let Some(u) = url {
        body.push_str(&format!("url={u}\n"));
    }
    text(StatusCode::OK, body)
}

async fn release_file(AxPath((version, file)): AxPath<(String, String)>) -> Response {
    // Only well-formed bundle names (or their .sha256) for THIS version: no
    // path separators, no traversal, nothing else in the dist dir is served.
    let (bundle, is_sha) = match file.strip_suffix(".sha256") {
        Some(b) => (b, true),
        None => (file.as_str(), false),
    };
    let Some((ver, platform)) = parse_bundle_file_name(bundle) else {
        return text(StatusCode::NOT_FOUND, "not found\n".into());
    };
    if ver.as_str() != version || bundle != bundle_file_name(&version, platform) {
        return text(StatusCode::NOT_FOUND, "not found\n".into());
    }
    let Some(dir) = dist_dir() else {
        return text(StatusCode::NOT_FOUND, "not found\n".into());
    };
    let path = dir.join(&file);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let ctype = if is_sha {
                "text/plain; charset=utf-8"
            } else {
                "application/gzip"
            };
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, ctype.to_string()),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{file}\""),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => text(StatusCode::NOT_FOUND, "not found\n".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    #[test]
    fn installer_gets_the_public_url() {
        let s = render_install_sh(Some("https://central.example"));
        assert!(s.contains("CENTRAL_DEFAULT='https://central.example'"));
        assert!(!s.contains(CENTRAL_PLACEHOLDER));
        assert!(render_install_sh(None).contains(CENTRAL_PLACEHOLDER));
        assert!(s.starts_with("#!/bin/sh"));
    }

    #[test]
    fn scan_picks_newest_for_the_platform_and_exact_versions() {
        let d = tempfile::tempdir().unwrap();
        for (v, p) in [
            ("2.0.0", "linux-x86_64"),
            ("2.1.0-rc.1", "linux-x86_64"),
            ("2.1.0", "linux-x86_64"),
            ("9.9.9", "linux-aarch64"),
        ] {
            let f = bundle_file_name(v, p);
            write(d.path(), &format!("{f}.sha256"), &format!("{SHA}  {f}\n"));
        }
        write(
            d.path(),
            "agentum-engine-3.0.0-linux-x86_64.tar.gz.sha256",
            "not-a-hash\n",
        );
        write(d.path(), "README.sha256", &format!("{SHA}  x\n"));
        let all = scan_releases(d.path(), "linux-x86_64");
        assert_eq!(all.len(), 3);
        let newest = choose_release(all.clone(), None).unwrap();
        assert_eq!(newest.version.as_str(), "2.1.0");
        assert_eq!(newest.sha256, SHA);
        assert_eq!(
            choose_release(all.clone(), Some("2.1.0-rc.1"))
                .unwrap()
                .version
                .as_str(),
            "2.1.0-rc.1"
        );
        assert!(choose_release(all, Some("1.0.0")).is_none());
        assert_eq!(
            choose_release(scan_releases(d.path(), "linux-aarch64"), None)
                .unwrap()
                .version
                .as_str(),
            "9.9.9"
        );
    }

    #[test]
    fn release_url_substitutes_version() {
        assert_eq!(
            release_url(
                "https://gh/r/releases/download/engine-v{version}",
                "2.1.0",
                "f.tar.gz"
            ),
            "https://gh/r/releases/download/engine-v2.1.0/f.tar.gz"
        );
        assert_eq!(
            release_url("https://cdn/e", "2.1.0", "f"),
            "https://cdn/e/f"
        );
    }

    #[test]
    fn sha_file_parsing() {
        assert_eq!(
            parse_sha256_file(&format!("{}  f\n", SHA.to_uppercase())).as_deref(),
            Some(SHA)
        );
        assert!(parse_sha256_file("abc  f").is_none());
        assert!(parse_sha256_file("").is_none());
    }
}
