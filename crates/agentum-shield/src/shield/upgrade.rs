//! R09 (issue #9 / WS4) — in-place engine upgrades.
//!
//! `agentum-shield upgrade` (run by the operator, or by the daemon's
//! auto-upgrade loop through `systemd-run`, i.e. OUTSIDE the service cgroup it
//! is about to restart):
//!
//! 1. asks central for the device's upgrade target with the DEVICE KEY
//!    (`GET /api/v1/device/engine/target`) and verifies its Ed25519 signature
//!    against the policy-publisher key the engine already pins
//!    (`<policy dir>/publisher.pubkey.hex`), plus platform and freshness;
//! 2. downloads the bundle (https only unless `--insecure-http`) and checks
//!    its SHA-256 against the SIGNED record;
//! 3. extracts it, checks `SHA256SUMS` and the bundle architecture;
//! 4. swaps the managed files atomically (temp file + rename, old copies kept
//!    under `/var/lib/agentum/upgrade/rollback`);
//! 5. restarts the service — the daemon leaves its nft/iptables REDIRECT rules
//!    in place across a stop, and with R05 the proxy restores its last policy
//!    at once, so traffic is never left un-intercepted; no re-enrol happens
//!    (R07: start-up uses the device key);
//! 6. waits for the new engine to report the new version and for the data
//!    plane to accept connections; otherwise it restores the old files,
//!    restarts again and reports a rollback.
//!
//! Every step is a function over a [`Layout`] (a filesystem root) so it is
//! tested on temp dirs; only [`SystemdService`] and the HTTP calls touch the
//! real host.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agentum_core::engine_target::{EngineTarget, EngineTargetResponse, SignedRelease};
use agentum_core::engine_version::EngineVersion;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Files a bundle replaces: (path in the bundle, installed path, mode).
pub const MANAGED: &[(&str, &str, u32)] = &[
    ("bin/agentum-shield", "usr/local/bin/agentum-shield", 0o755),
    (
        "bin/agentum-shield-proxy",
        "usr/local/bin/agentum-shield-proxy",
        0o755,
    ),
    (
        "lib/agentum-ebpf.o",
        "usr/local/lib/agentum/agentum-ebpf.o",
        0o644,
    ),
    (
        "lib/agentum-ebpf-uprobe",
        "usr/local/lib/agentum/agentum-ebpf-uprobe",
        0o644,
    ),
    (
        "share/agentum/intercept.sh",
        "usr/local/share/agentum/intercept.sh",
        0o755,
    ),
    (
        "service/agentum-shield.service",
        "usr/local/share/agentum/agentum-shield.service",
        0o644,
    ),
    (
        "service/install-shield.sh",
        "usr/local/share/agentum/install-shield.sh",
        0o755,
    ),
    ("BUILD_INFO", "usr/local/share/agentum/BUILD_INFO", 0o644),
];

/// A signed target older than this is refused (replay of an old record).
pub const TARGET_MAX_AGE_SECS: i64 = 15 * 60;

#[derive(Debug, thiserror::Error)]
pub enum UpgradeError {
    #[error("{0}")]
    Config(String),
    #[error("central: {0}")]
    Central(String),
    #[error("signature: {0}")]
    Signature(String),
    #[error("bundle: {0}")]
    Bundle(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("the new engine did not become healthy; rolled back to {0}")]
    RolledBack(String),
}

/// Filesystem root the upgrade operates on (`/` in production).
#[derive(Debug, Clone)]
pub struct Layout {
    pub root: PathBuf,
    /// `AGENTUM_POLICY_DIR` relative to `root` (holds the pinned publisher key).
    pub policy_dir: PathBuf,
}

impl Layout {
    pub fn system() -> Self {
        let policy_dir = std::env::var("AGENTUM_POLICY_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/var/lib/agentum/policy"));
        Self {
            root: PathBuf::from("/"),
            policy_dir,
        }
    }
    pub fn at(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }
    pub fn device_key(&self) -> PathBuf {
        self.at(agentum_core::device_credential::DEFAULT_DEVICE_KEY_PATH)
    }
    pub fn engine_state(&self) -> PathBuf {
        self.at("var/lib/agentum/.agentum/engine_state.json")
    }
    pub fn last_result(&self) -> PathBuf {
        self.at("var/lib/agentum/.agentum/upgrade_last.json")
    }
    pub fn pinned_pubkey(&self) -> PathBuf {
        self.root
            .join(
                self.policy_dir
                    .strip_prefix("/")
                    .unwrap_or(&self.policy_dir),
            )
            .join("publisher.pubkey.hex")
    }
    pub fn staging(&self) -> PathBuf {
        self.at("var/lib/agentum/upgrade")
    }
    pub fn identity(&self) -> PathBuf {
        self.at(agentum_shield::identity::DEFAULT_IDENTITY_PATH)
    }
}

/// What the running daemon writes at start (and the upgrade health check
/// reads): its version, build id, and the central it talks to.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineState {
    pub version: String,
    pub build_id: String,
    pub gateway: String,
    pub started_at: String,
    pub pid: u32,
}

impl EngineState {
    pub fn current(gateway: &str) -> Self {
        Self {
            version: agentum_shield::ENGINE_VERSION.to_string(),
            build_id: agentum_shield::ENGINE_BUILD_ID.to_string(),
            gateway: gateway.trim_end_matches('/').to_string(),
            started_at: chrono::Utc::now().to_rfc3339(),
            pid: std::process::id(),
        }
    }
    pub fn load(path: &Path) -> Option<Self> {
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }
    /// Atomic 0644 write (not secret).
    pub fn persist(&self, path: &Path) -> std::io::Result<()> {
        let body = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        write_atomic(path, &body, 0o644)
    }
}

/// Outcome of one upgrade run, persisted for operators / the auto loop.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeResult {
    pub at: String,
    pub from: String,
    pub to: Option<String>,
    /// `upgraded` | `up_to_date` | `no_release` | `rolled_back` | `failed`
    pub outcome: String,
    pub detail: String,
}

impl UpgradeResult {
    pub fn load(path: &Path) -> Option<Self> {
        serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
    }
}

fn write_atomic(path: &Path, body: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension(format!("agentum-new-{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
    }
    set_mode(&tmp, mode)?;
    std::fs::rename(&tmp, path)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// R09b — what THIS request expects the signed target to be about. A target
/// signed for another device, tenant or request, or naming another version
/// than the one asked for, is refused even though its signature is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    pub platform: String,
    pub device_id: String,
    pub tenant_id: String,
    pub nonce: String,
    /// `--to V`: the release must be exactly `V`.
    pub version: Option<String>,
}

/// Verify a signed target: signature (pinned publisher key), platform,
/// freshness and format.
pub fn verify_target(
    resp: &EngineTargetResponse,
    pinned_pubkey_hex: &str,
    expect: &Expect,
    now_unix: i64,
) -> Result<(), UpgradeError> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let pk: [u8; 32] = hex::decode(pinned_pubkey_hex.trim())
        .map_err(|_| UpgradeError::Signature("pinned publisher key is not hex".into()))?
        .try_into()
        .map_err(|_| UpgradeError::Signature("pinned publisher key is not 32 bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|_| UpgradeError::Signature("pinned publisher key is invalid".into()))?;
    let sig: [u8; 64] = hex::decode(resp.signature.trim())
        .map_err(|_| UpgradeError::Signature("signature is not hex".into()))?
        .try_into()
        .map_err(|_| UpgradeError::Signature("signature is not 64 bytes".into()))?;
    let bytes = resp
        .target
        .signed_bytes()
        .map_err(|e| UpgradeError::Signature(format!("encode: {e}")))?;
    vk.verify(&bytes, &Signature::from_bytes(&sig))
        .map_err(|_| {
            UpgradeError::Signature(
                "signature does NOT verify against the pinned publisher key".into(),
            )
        })?;
    let t = &resp.target;
    if t.format_version != agentum_core::engine_target::ENGINE_TARGET_FORMAT_VERSION {
        return Err(UpgradeError::Signature(format!(
            "unsupported target format {}",
            t.format_version
        )));
    }
    if t.platform != expect.platform {
        return Err(UpgradeError::Signature(format!(
            "target is for {}, this engine is {}",
            t.platform, expect.platform
        )));
    }
    if t.device_id != expect.device_id || t.tenant_id != expect.tenant_id {
        return Err(UpgradeError::Signature(
            "target was signed for another device or tenant".into(),
        ));
    }
    if t.nonce.as_deref() != Some(expect.nonce.as_str()) {
        return Err(UpgradeError::Signature(
            "target does not answer this request (nonce mismatch — replay?)".into(),
        ));
    }
    if let (Some(want), Some(rel)) = (expect.version.as_deref(), t.release.as_ref()) {
        if rel.version != want {
            return Err(UpgradeError::Signature(format!(
                "asked for {want}, the signed target names {}",
                rel.version
            )));
        }
    }
    if (now_unix - t.issued_at).abs() > TARGET_MAX_AGE_SECS {
        return Err(UpgradeError::Signature(
            "target record is stale (clock skew or replay)".into(),
        ));
    }
    Ok(())
}

/// What to do given the running version and a verified target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    UpToDate,
    NoRelease,
    Install(SignedRelease),
}

pub fn decide(current: &str, target: &EngineTarget, force: bool) -> Decision {
    let Some(rel) = target.release.clone() else {
        return Decision::NoRelease;
    };
    if force {
        return Decision::Install(rel);
    }
    match (
        EngineVersion::parse(current),
        EngineVersion::parse(&rel.version),
    ) {
        (Some(c), Some(n)) if n > c => Decision::Install(rel),
        (None, Some(_)) => Decision::Install(rel),
        _ => Decision::UpToDate,
    }
}

/// The auto-upgrade loop installs only when central's policy asks for it.
pub fn auto_should_install(current: &str, target: &EngineTarget) -> Option<SignedRelease> {
    if !target.policy.auto_upgrade {
        return None;
    }
    match decide(current, target, false) {
        Decision::Install(r) => Some(r),
        _ => None,
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Check every entry of `<dir>/SHA256SUMS` and that the bundle was built for
/// this CPU (`arch:` in BUILD_INFO).
pub fn verify_bundle_dir(dir: &Path, expect_arch: &str) -> Result<(), UpgradeError> {
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS"))
        .map_err(|_| UpgradeError::Bundle("bundle has no SHA256SUMS".into()))?;
    let mut n = 0;
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let (hash, name) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| UpgradeError::Bundle(format!("bad SHA256SUMS line: {line}")))?;
        let name = name.trim().trim_start_matches('*').trim_start_matches("./");
        if name.contains("..") || name.starts_with('/') {
            return Err(UpgradeError::Bundle(format!(
                "unsafe path in SHA256SUMS: {name}"
            )));
        }
        let got = sha256_file(&dir.join(name))
            .map_err(|_| UpgradeError::Bundle(format!("{name} listed but missing")))?;
        if !got.eq_ignore_ascii_case(hash.trim()) {
            return Err(UpgradeError::Bundle(format!("{name}: checksum mismatch")));
        }
        n += 1;
    }
    if n == 0 {
        return Err(UpgradeError::Bundle("SHA256SUMS is empty".into()));
    }
    let info = std::fs::read_to_string(dir.join("BUILD_INFO")).unwrap_or_default();
    let arch = info
        .lines()
        .find_map(|l| l.strip_prefix("arch:"))
        .map(str::trim)
        .unwrap_or("");
    if arch != expect_arch {
        return Err(UpgradeError::Bundle(format!(
            "bundle is for '{arch}', this host is {expect_arch}"
        )));
    }
    if !dir.join("bin/agentum-shield").is_file() {
        return Err(UpgradeError::Bundle(
            "bundle has no bin/agentum-shield".into(),
        ));
    }
    Ok(())
}

/// One replaced file (for rollback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swapped {
    pub dest: PathBuf,
    /// Copy of the previous file, `None` when the file is new.
    pub backup: Option<PathBuf>,
}

/// Replace every managed file the bundle carries. Each file goes through a
/// temp file in the destination directory + `rename`, so a running process
/// keeps its old image and nothing is ever half-written. The previous file is
/// copied to `backup_dir` first.
pub fn swap_files(
    layout: &Layout,
    bundle_dir: &Path,
    backup_dir: &Path,
) -> Result<Vec<Swapped>, UpgradeError> {
    let mut done = Vec::new();
    for (src_rel, dest_rel, mode) in MANAGED {
        let src = bundle_dir.join(src_rel);
        if !src.is_file() {
            continue;
        }
        let dest = layout.at(dest_rel);
        let backup = if dest.is_file() {
            let b = backup_dir.join(dest_rel);
            if let Some(p) = b.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::copy(&dest, &b)?;
            Some(b)
        } else {
            None
        };
        let body = std::fs::read(&src)?;
        if let Err(e) = write_atomic(&dest, &body, *mode) {
            // Undo what already moved before surfacing the error.
            let _ = restore_files(&done);
            return Err(e.into());
        }
        done.push(Swapped { dest, backup });
    }
    if done.is_empty() {
        return Err(UpgradeError::Bundle(
            "bundle contains none of the managed files".into(),
        ));
    }
    Ok(done)
}

/// Put back what [`swap_files`] replaced.
pub fn restore_files(swapped: &[Swapped]) -> std::io::Result<()> {
    let mut first_err = None;
    for s in swapped.iter().rev() {
        let r = match &s.backup {
            Some(b) => std::fs::read(b).and_then(|body| {
                let mode = file_mode(b).unwrap_or(0o755);
                write_atomic(&s.dest, &body, mode)
            }),
            None => std::fs::remove_file(&s.dest),
        };
        if let Err(e) = r {
            first_err.get_or_insert(e);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[cfg(unix)]
fn file_mode(p: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn file_mode(_p: &Path) -> Option<u32> {
    None
}

/// The service the upgrade restarts.
pub trait ServiceCtl {
    fn restart(&self) -> Result<(), String>;
    /// True once the restarted engine is serving (data plane accepts).
    fn serving(&self) -> bool;
}

/// Production: `systemctl restart agentum-shield` + a TCP probe of the
/// shield-proxy listener.
pub struct SystemdService {
    pub unit: String,
    pub data_plane_port: u16,
}

impl ServiceCtl for SystemdService {
    fn restart(&self) -> Result<(), String> {
        let out = std::process::Command::new("systemctl")
            .args(["restart", &self.unit])
            .output()
            .map_err(|e| format!("systemctl: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
    fn serving(&self) -> bool {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], self.data_plane_port));
        std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
    }
}

/// Healthy = the engine that is now running reports `expect_version` (it
/// rewrote `engine_state.json` after the restart) AND the data plane serves.
pub fn wait_healthy(
    layout: &Layout,
    svc: &dyn ServiceCtl,
    expect_version: &str,
    timeout: Duration,
    poll: Duration,
) -> bool {
    let start = std::time::Instant::now();
    loop {
        let running = EngineState::load(&layout.engine_state()).map(|s| s.version);
        if running.as_deref() == Some(expect_version) && svc.serving() {
            return true;
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(poll);
    }
}

/// Install an already-verified, extracted bundle: swap, restart, health-check,
/// roll back on failure. Returns the installed version.
pub fn install_extracted(
    layout: &Layout,
    svc: &dyn ServiceCtl,
    bundle_dir: &Path,
    version: &str,
    health_timeout: Duration,
    poll: Duration,
) -> Result<String, UpgradeError> {
    let previous = EngineState::load(&layout.engine_state())
        .map(|s| s.version)
        .unwrap_or_else(|| agentum_shield::ENGINE_VERSION.to_string());
    let backup_dir = layout.staging().join("rollback");
    let _ = std::fs::remove_dir_all(&backup_dir);
    std::fs::create_dir_all(&backup_dir)?;
    let swapped = swap_files(layout, bundle_dir, &backup_dir)?;
    tracing::info!(files = swapped.len(), %version, "engine files swapped; restarting the service");
    let restarted = svc.restart();
    if restarted.is_ok() && wait_healthy(layout, svc, version, health_timeout, poll) {
        return Ok(version.to_string());
    }
    tracing::error!(
        error = ?restarted.err(),
        %version,
        "new engine did not become healthy — rolling back"
    );
    restore_files(&swapped)?;
    let _ = svc.restart();
    Err(UpgradeError::RolledBack(previous))
}

/// Inputs of one upgrade run.
#[derive(Debug, Clone, Default)]
pub struct UpgradeOpts {
    pub gateway: Option<String>,
    pub to: Option<String>,
    pub force: bool,
    pub check_only: bool,
    pub insecure_http: bool,
}

fn require_https(what: &str, url: &str, insecure: bool) -> Result<(), UpgradeError> {
    if url.starts_with("https://") || (insecure && url.starts_with("http://")) {
        Ok(())
    } else {
        Err(UpgradeError::Config(format!(
            "{what} must be https:// ({url}); --insecure-http only on an isolated lab network"
        )))
    }
}

/// Fetch + verify the signed target for this device.
pub async fn fetch_target(
    client: &reqwest::Client,
    layout: &Layout,
    gateway: &str,
    version: Option<&str>,
) -> Result<EngineTargetResponse, UpgradeError> {
    let key = agentum_core::device_credential::read_device_api_key(&layout.device_key())
        .ok_or_else(|| {
            UpgradeError::Config("no live device key — is this device enrolled?".into())
        })?;
    let platform = agentum_shield::engine_platform();
    let identity = agentum_shield::identity::Identity::load(&layout.identity()).map_err(|e| {
        UpgradeError::Config(format!(
            "no device identity ({e}) — is this device enrolled?"
        ))
    })?;
    let nonce = {
        use rand::RngCore;
        let mut b = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut b);
        hex::encode(b)
    };
    let mut req = client
        .get(format!(
            "{}/api/v1/device/engine/target",
            gateway.trim_end_matches('/')
        ))
        .header("X-Api-Key", key)
        .query(&[("platform", platform.as_str()), ("nonce", nonce.as_str())]);
    if let Some(v) = version {
        req = req.query(&[("version", v)]);
    }
    let resp = req.send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(UpgradeError::Central(format!("{status}: {body}")));
    }
    let target: EngineTargetResponse = resp.json().await?;
    let pinned = std::fs::read_to_string(layout.pinned_pubkey()).map_err(|_| {
        UpgradeError::Signature(format!(
            "no pinned publisher key at {} — refusing an unverifiable upgrade",
            layout.pinned_pubkey().display()
        ))
    })?;
    let expect = Expect {
        platform,
        device_id: identity.device_id,
        tenant_id: identity.tenant_id,
        nonce,
        version: version.map(str::to_string),
    };
    verify_target(&target, &pinned, &expect, chrono::Utc::now().timestamp())?;
    Ok(target)
}

/// The full `agentum-shield upgrade` flow.
pub async fn run(
    opts: UpgradeOpts,
    layout: &Layout,
    svc: &dyn ServiceCtl,
) -> Result<UpgradeResult, UpgradeError> {
    let current = agentum_shield::ENGINE_VERSION.to_string();
    let gateway = opts
        .gateway
        .clone()
        .or_else(|| EngineState::load(&layout.engine_state()).map(|s| s.gateway))
        .ok_or_else(|| UpgradeError::Config("no central URL: pass --gateway".into()))?;
    require_https("central URL", &gateway, opts.insecure_http)?;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(600))
        .build()?;
    let target = fetch_target(&client, layout, &gateway, opts.to.as_deref()).await?;
    let mut result = UpgradeResult {
        at: chrono::Utc::now().to_rfc3339(),
        from: current.clone(),
        to: None,
        outcome: String::new(),
        detail: String::new(),
    };
    let rel = match decide(&current, &target.target, opts.force) {
        Decision::NoRelease => {
            result.outcome = "no_release".into();
            result.detail = "central has no published bundle for this platform/version".into();
            return Ok(result);
        }
        Decision::UpToDate => {
            result.outcome = "up_to_date".into();
            result.detail = format!("running {current}");
            return Ok(result);
        }
        Decision::Install(r) => r,
    };
    result.to = Some(rel.version.clone());
    if opts.check_only {
        result.outcome = "update_available".into();
        result.detail = format!("{current} → {}", rel.version);
        return Ok(result);
    }

    // Download + verify against the SIGNED sha256.
    let url = rel.url.clone().unwrap_or_else(|| {
        format!(
            "{}/engine/releases/{}/{}",
            gateway.trim_end_matches('/'),
            rel.version,
            rel.file
        )
    });
    require_https("bundle URL", &url, opts.insecure_http)?;
    let stage = layout.staging().join(&rel.version);
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage)?;
    let tarball = stage.join(&rel.file);
    let bytes = client
        .get(&url)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    std::fs::write(&tarball, &bytes)?;
    let got = sha256_file(&tarball)?;
    if !got.eq_ignore_ascii_case(&rel.sha256) {
        return Err(UpgradeError::Bundle(format!(
            "download SHA-256 {got} does not match the signed {}",
            rel.sha256
        )));
    }
    let extract = stage.join("bundle");
    std::fs::create_dir_all(&extract)?;
    let status = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(&tarball)
        .arg("-C")
        .arg(&extract)
        .status()?;
    if !status.success() {
        return Err(UpgradeError::Bundle("could not extract the bundle".into()));
    }
    verify_bundle_dir(&extract, std::env::consts::ARCH)?;

    let svc_result = install_extracted(
        layout,
        svc,
        &extract,
        &rel.version,
        Duration::from_secs(120),
        Duration::from_secs(2),
    );
    let _ = std::fs::remove_dir_all(&stage);
    match svc_result {
        Ok(v) => {
            result.outcome = "upgraded".into();
            result.detail = format!("{current} → {v}");
            Ok(result)
        }
        Err(e) => {
            result.outcome = if matches!(e, UpgradeError::RolledBack(_)) {
                "rolled_back".into()
            } else {
                "failed".into()
            };
            result.detail = e.to_string();
            record(layout, &result);
            Err(e)
        }
    }
}

/// Persist the outcome (best-effort) for operators and the auto loop.
pub fn record(layout: &Layout, r: &UpgradeResult) {
    if let Ok(body) = serde_json::to_vec_pretty(r) {
        let _ = write_atomic(&layout.last_result(), &body, 0o644);
    }
}

/// R09 — the daemon's auto-upgrade loop: every 6 h (first after 10 min), ask
/// for the signed target; when central's policy has `auto_upgrade` and a newer
/// release is published, hand off to `agentum-shield upgrade` in a transient
/// systemd unit (outside this service's cgroup, which the upgrade restarts).
/// A version that rolled back is not retried for 24 h.
pub fn spawn_auto_upgrade_loop(gateway: String) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let layout = Layout::system();
        let Ok(client) = crate::register::central_client() else {
            tracing::error!("auto-upgrade disabled: HTTP client build failed");
            return;
        };
        tokio::time::sleep(Duration::from_secs(600)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
        loop {
            interval.tick().await;
            let target = match fetch_target(&client, &layout, &gateway, None).await {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(error = %e, "auto-upgrade check failed (will retry)");
                    continue;
                }
            };
            let Some(rel) = auto_should_install(agentum_shield::ENGINE_VERSION, &target.target)
            else {
                continue;
            };
            if recently_rolled_back(&layout, &rel.version, chrono::Utc::now()) {
                tracing::warn!(version = %rel.version, "skipping auto-upgrade: it rolled back < 24 h ago");
                continue;
            }
            tracing::info!(from = agentum_shield::ENGINE_VERSION, to = %rel.version, "starting auto-upgrade");
            let spawned = std::process::Command::new("systemd-run")
                .args([
                    "--unit=agentum-shield-upgrade",
                    "--collect",
                    "--quiet",
                    "/usr/local/bin/agentum-shield",
                    "upgrade",
                    "--to",
                    &rel.version,
                    "--gateway",
                    &gateway,
                ])
                .args(gateway.starts_with("http://").then_some("--insecure-http"))
                .status();
            match spawned {
                Ok(s) if s.success() => {}
                Ok(s) => tracing::warn!(status = %s, "systemd-run for the auto-upgrade failed"),
                Err(e) => {
                    tracing::warn!(error = %e, "systemd-run unavailable; auto-upgrade skipped")
                }
            }
        }
    })
}

pub fn recently_rolled_back(
    layout: &Layout,
    version: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    let Some(r) = UpgradeResult::load(&layout.last_result()) else {
        return false;
    };
    r.outcome == "rolled_back"
        && r.to.as_deref() == Some(version)
        && chrono::DateTime::parse_from_rfc3339(&r.at)
            .map(|t| now - t.with_timezone(&chrono::Utc) < chrono::Duration::hours(24))
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::engine_target::{EnginePolicy, ENGINE_TARGET_FORMAT_VERSION};
    use ed25519_dalek::{Signer, SigningKey};
    use std::cell::Cell;

    fn target(version: Option<&str>, auto: bool) -> EngineTarget {
        EngineTarget {
            format_version: ENGINE_TARGET_FORMAT_VERSION,
            tenant_id: "t".into(),
            device_id: "d".into(),
            platform: agentum_shield::engine_platform(),
            policy: EnginePolicy {
                target_version: version.map(str::to_string),
                min_version: None,
                auto_upgrade: auto,
            },
            release: version.map(|v| SignedRelease {
                version: v.into(),
                file: format!("agentum-engine-{v}-linux-x86_64.tar.gz"),
                sha256: "a".repeat(64),
                url: None,
            }),
            issued_at: 1_000,
            nonce: Some("n0nce".into()),
        }
    }

    fn expect() -> Expect {
        Expect {
            platform: agentum_shield::engine_platform(),
            device_id: "d".into(),
            tenant_id: "t".into(),
            nonce: "n0nce".into(),
            version: None,
        }
    }

    fn signed(t: EngineTarget, sk: &SigningKey) -> EngineTargetResponse {
        let sig = sk.sign(&t.signed_bytes().unwrap());
        EngineTargetResponse {
            target: t,
            signature: hex::encode(sig.to_bytes()),
        }
    }

    #[test]
    fn signature_platform_and_freshness_are_enforced() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = hex::encode(sk.verifying_key().to_bytes());
        let good = signed(target(Some("9.0.0"), false), &sk);
        verify_target(&good, &pk, &expect(), 1_010).unwrap();

        // Tampered field (e.g. swapped sha256) → signature fails.
        let mut evil = good.clone();
        if let Some(r) = evil.target.release.as_mut() {
            r.sha256 = "b".repeat(64);
        }
        assert!(matches!(
            verify_target(&evil, &pk, &expect(), 1_010),
            Err(UpgradeError::Signature(_))
        ));
        // Another key → fails.
        let other = hex::encode(
            SigningKey::from_bytes(&[8u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(verify_target(&good, &other, &expect(), 1_010).is_err());
        // Wrong platform → fails.
        let e = Expect {
            platform: "linux-riscv64".into(),
            ..expect()
        };
        assert!(verify_target(&good, &pk, &e, 1_010).is_err());
        // Stale record → fails.
        assert!(verify_target(&good, &pk, &expect(), 1_000 + TARGET_MAX_AGE_SECS + 1).is_err());
    }

    /// R09b — a validly SIGNED target for another device / tenant / request /
    /// version is still refused; and a signature over the bare JSON (without
    /// the domain prefix, i.e. some other signed message) does not verify.
    #[test]
    fn signed_target_is_bound_to_this_device_request_and_version() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = hex::encode(sk.verifying_key().to_bytes());
        let good = signed(target(Some("9.0.0"), false), &sk);
        let cases = [
            (
                "device",
                Expect {
                    device_id: "other".into(),
                    ..expect()
                },
            ),
            (
                "tenant",
                Expect {
                    tenant_id: "other".into(),
                    ..expect()
                },
            ),
            (
                "nonce",
                Expect {
                    nonce: "replayed".into(),
                    ..expect()
                },
            ),
            (
                "version",
                Expect {
                    version: Some("8.0.0".into()),
                    ..expect()
                },
            ),
        ];
        for (what, e) in cases {
            assert!(
                matches!(
                    verify_target(&good, &pk, &e, 1_010),
                    Err(UpgradeError::Signature(_))
                ),
                "{what} mismatch must be refused"
            );
        }
        let asked = Expect {
            version: Some("9.0.0".into()),
            ..expect()
        };
        assert!(verify_target(&good, &pk, &asked, 1_010).is_ok());
        // Domain separation.
        let raw_sig = sk.sign(&serde_json::to_vec(&good.target).unwrap());
        let cross = EngineTargetResponse {
            target: good.target.clone(),
            signature: hex::encode(raw_sig.to_bytes()),
        };
        assert!(verify_target(&cross, &pk, &expect(), 1_010).is_err());
    }

    #[test]
    fn decisions() {
        assert_eq!(
            decide("2.0.0", &target(None, false), false),
            Decision::NoRelease
        );
        assert_eq!(
            decide("2.1.0", &target(Some("2.1.0"), false), false),
            Decision::UpToDate
        );
        assert_eq!(
            decide("2.2.0", &target(Some("2.1.0"), false), false),
            Decision::UpToDate
        );
        assert!(matches!(
            decide("2.0.0", &target(Some("2.1.0"), false), false),
            Decision::Install(_)
        ));
        assert!(matches!(
            decide("2.1.0", &target(Some("2.1.0"), false), true),
            Decision::Install(_)
        ));
        assert!(auto_should_install("2.0.0", &target(Some("2.1.0"), false)).is_none());
        assert!(auto_should_install("2.0.0", &target(Some("2.1.0"), true)).is_some());
        assert!(auto_should_install("2.1.0", &target(Some("2.1.0"), true)).is_none());
    }

    fn layout(root: &Path) -> Layout {
        Layout {
            root: root.to_path_buf(),
            policy_dir: PathBuf::from("/var/lib/agentum/policy"),
        }
    }

    /// A bundle dir with every managed file + SHA256SUMS + BUILD_INFO.
    fn make_bundle(dir: &Path, version: &str) {
        for (src, _, _) in MANAGED {
            let p = dir.join(src);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let body = if *src == "BUILD_INFO" {
                format!(
                    "agentum-shield-version: {version}\narch: {}\n",
                    std::env::consts::ARCH
                )
            } else {
                format!("{src} {version}\n")
            };
            std::fs::write(&p, body).unwrap();
        }
        let mut sums = String::new();
        for (src, _, _) in MANAGED {
            sums.push_str(&format!(
                "{}  ./{src}\n",
                sha256_file(&dir.join(src)).unwrap()
            ));
        }
        std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    }

    fn install_old(l: &Layout, version: &str) {
        for (_, dest, _) in MANAGED {
            let p = l.at(dest);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, format!("old {version}\n")).unwrap();
        }
    }

    #[test]
    fn bundle_checks() {
        let d = tempfile::tempdir().unwrap();
        make_bundle(d.path(), "2.1.0");
        verify_bundle_dir(d.path(), std::env::consts::ARCH).unwrap();
        assert!(
            verify_bundle_dir(d.path(), "riscv64").is_err(),
            "wrong arch refused"
        );
        std::fs::write(d.path().join("bin/agentum-shield"), "tampered").unwrap();
        assert!(matches!(
            verify_bundle_dir(d.path(), std::env::consts::ARCH),
            Err(UpgradeError::Bundle(_))
        ));
    }

    /// Fake service: "restarting" runs `on_restart` (which plays the new
    /// daemon writing engine_state.json, or not).
    struct FakeSvc<'a> {
        restarts: Cell<u32>,
        serving: bool,
        on_restart: Box<dyn Fn(u32) + 'a>,
    }
    impl ServiceCtl for FakeSvc<'_> {
        fn restart(&self) -> Result<(), String> {
            let n = self.restarts.get() + 1;
            self.restarts.set(n);
            (self.on_restart)(n);
            Ok(())
        }
        fn serving(&self) -> bool {
            self.serving
        }
    }

    fn write_state(l: &Layout, v: &str) {
        let mut s = EngineState::current("https://c");
        s.version = v.into();
        s.persist(&l.engine_state()).unwrap();
    }

    #[test]
    fn healthy_upgrade_swaps_every_file() {
        let root = tempfile::tempdir().unwrap();
        let l = layout(root.path());
        install_old(&l, "2.0.0");
        write_state(&l, "2.0.0");
        let b = tempfile::tempdir().unwrap();
        make_bundle(b.path(), "2.1.0");
        let svc = FakeSvc {
            restarts: Cell::new(0),
            serving: true,
            on_restart: Box::new(|_| write_state(&l, "2.1.0")),
        };
        let v = install_extracted(
            &l,
            &svc,
            b.path(),
            "2.1.0",
            Duration::from_millis(200),
            Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(v, "2.1.0");
        assert_eq!(svc.restarts.get(), 1);
        for (src, dest, _) in MANAGED {
            assert_eq!(
                std::fs::read_to_string(l.at(dest)).unwrap(),
                std::fs::read_to_string(b.path().join(src)).unwrap(),
                "{dest} replaced"
            );
        }
        #[cfg(unix)]
        assert_eq!(
            file_mode(&l.at("usr/local/bin/agentum-shield")),
            Some(0o755)
        );
    }

    #[test]
    fn unhealthy_upgrade_rolls_back_and_restarts_the_old_engine() {
        let root = tempfile::tempdir().unwrap();
        let l = layout(root.path());
        install_old(&l, "2.0.0");
        write_state(&l, "2.0.0");
        let b = tempfile::tempdir().unwrap();
        make_bundle(b.path(), "2.1.0");
        // The new engine never reports 2.1.0 (crash-loop).
        let svc = FakeSvc {
            restarts: Cell::new(0),
            serving: true,
            on_restart: Box::new(|_| {}),
        };
        let err = install_extracted(
            &l,
            &svc,
            b.path(),
            "2.1.0",
            Duration::from_millis(100),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert!(
            matches!(err, UpgradeError::RolledBack(ref v) if v == "2.0.0"),
            "{err}"
        );
        assert_eq!(
            svc.restarts.get(),
            2,
            "restarted once for the new, once for the restored engine"
        );
        for (_, dest, _) in MANAGED {
            assert_eq!(
                std::fs::read_to_string(l.at(dest)).unwrap(),
                "old 2.0.0\n",
                "{dest} restored"
            );
        }
        // Data plane down also counts as unhealthy.
        let svc2 = FakeSvc {
            restarts: Cell::new(0),
            serving: false,
            on_restart: Box::new(|_| write_state(&l, "2.1.0")),
        };
        assert!(install_extracted(
            &l,
            &svc2,
            b.path(),
            "2.1.0",
            Duration::from_millis(100),
            Duration::from_millis(10)
        )
        .is_err());
    }

    #[test]
    fn new_files_are_removed_on_rollback() {
        let root = tempfile::tempdir().unwrap();
        let l = layout(root.path());
        // Only the binaries exist before; the rest are new.
        for dest in [
            "usr/local/bin/agentum-shield",
            "usr/local/bin/agentum-shield-proxy",
        ] {
            std::fs::create_dir_all(l.at(dest).parent().unwrap()).unwrap();
            std::fs::write(l.at(dest), "old").unwrap();
        }
        let b = tempfile::tempdir().unwrap();
        make_bundle(b.path(), "2.1.0");
        let swapped = swap_files(&l, b.path(), &root.path().join("bk")).unwrap();
        restore_files(&swapped).unwrap();
        assert_eq!(
            std::fs::read_to_string(l.at("usr/local/bin/agentum-shield")).unwrap(),
            "old"
        );
        assert!(!l.at("usr/local/lib/agentum/agentum-ebpf.o").exists());
    }

    #[test]
    fn rollback_memory_blocks_a_retry_for_a_day() {
        let root = tempfile::tempdir().unwrap();
        let l = layout(root.path());
        let now = chrono::Utc::now();
        assert!(!recently_rolled_back(&l, "2.1.0", now));
        record(
            &l,
            &UpgradeResult {
                at: now.to_rfc3339(),
                from: "2.0.0".into(),
                to: Some("2.1.0".into()),
                outcome: "rolled_back".into(),
                detail: String::new(),
            },
        );
        assert!(recently_rolled_back(&l, "2.1.0", now));
        assert!(!recently_rolled_back(&l, "2.2.0", now));
        assert!(!recently_rolled_back(
            &l,
            "2.1.0",
            now + chrono::Duration::hours(25)
        ));
    }
}
