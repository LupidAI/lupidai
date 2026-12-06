//! R05 — the proxy's last-known-good (LKG) bundle.
//!
//! A running proxy that loses central keeps its last policy and its Observe
//! posture until the posture TTL; a restart must not change that. After every
//! parsed poll the record is brought in line with what the proxy now
//! enforces — the raw body of the last poll whose policy LOADED (verbatim, so
//! fields added later round-trip), the CONFIGURED binding, gateway and
//! tenant, the wall clock of that poll and the posture-epoch ordering state,
//! plus, when the latest poll's policy did NOT load, the forced Enforce — and
//! at start the record is restored before the sync loop and the accept loops
//! run, so the proxy enforces exactly what it enforced before the restart
//! (same policy, posture, Observe deadline and ordering).
//!
//! R23: record version 2. Version 1 records also carried the Gate-3 rules of
//! an unloaded poll; Gate 3 is retired (§8.1), and a version-1 record is
//! refused like any other version mismatch (the proxy starts cold and the
//! first sync loads the live bundle).
//!
//! Fail-closed: a record that is not a regular file owned by the proxy's euid
//! with mode 0600, is not valid JSON, carries another version, was saved for
//! another binding / gateway / tenant, or whose bundle does not parse is
//! refused (WARN with the reason, file left in place) and the proxy starts
//! cold — deny-all until the first sync — exactly as before. A record that
//! no longer matches the live state and cannot be rewritten (disk full, I/O
//! error) is removed, so a restart never restores an OLDER state.
//!
//! Not covered by a signature (known gap, like the live posture): the file is
//! root-owned 0600 and written only by the root proxy. The daemon-verified
//! signed `bundle.current` Cedar still wins over the persisted policy text.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::bundle_fetch::ShieldBundleResponse;
use crate::posture::OrderingSnapshot;

/// Full path of the record; overrides the default (tests / operators).
pub const LAST_GOOD_PATH_ENV: &str = "AGENTUM__LAST_GOOD_BUNDLE_PATH";
/// Policy directory shared with the daemon's puller (`bundle.current`).
pub const POLICY_DIR_ENV: &str = "AGENTUM_POLICY_DIR";
pub const DEFAULT_POLICY_DIR: &str = "/var/lib/agentum/policy";
pub const LAST_GOOD_FILE_NAME: &str = "proxy-last-good.json";
/// On-disk record version (2 since R23: no Gate-3 rules).
pub const RECORD_VERSION: u64 = 2;
/// An unchanged body is rewritten (refreshing `fetched_at`) at most this
/// often. The lag can only make a restored Observe expire EARLIER.
pub const SAVE_REFRESH_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Minimum spacing between "could not save" WARNs.
pub const SAVE_WARN_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// A `fetched_at` up to this far ahead of the local clock counts as age 0;
/// further ahead (clock skew) the Observe posture is not restored.
pub const MAX_FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);
/// Body field whose array is a set (central builds it from a hash map keyed
/// by tool + args hash), hashed order-insensitively by [`content_digest`].
const HITL_GRANTS_KEY: &str = "hitl_grants";

/// The on-disk record (JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LastGoodRecord {
    pub version: u64,
    /// The CONFIGURED binding (`agent:<id>` / `device:<id>`).
    pub binding: String,
    /// The sync loop's gateway base URL.
    pub gateway_url: String,
    /// Tenant of the service HMAC (`""` on the legacy api-key path).
    pub tenant_id: String,
    /// RFC 3339 UTC wall clock of the poll that fetched `bundle` (refreshed
    /// at most every [`SAVE_REFRESH_INTERVAL`] while it stays unchanged).
    pub fetched_at: String,
    /// Posture-epoch ordering state at save time.
    pub posture_high_water: Option<i64>,
    pub posture_epoch_seen: bool,
    /// The raw `/policies?bundle=true` response body of the last poll whose
    /// policy LOADED, verbatim.
    pub bundle: serde_json::Value,
    /// Present when the LATEST parsed poll's policy did NOT load: the
    /// running proxy then keeps `bundle`'s policy (deny-with-stale) under a
    /// forced Enforce — a restart restores exactly that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unloaded_poll: Option<UnloadedPoll>,
}

/// Marker: the latest parsed poll's policy did not load, so the running
/// proxy is in a forced Enforce on the held bundle. (Before R23 it also
/// carried that poll's Gate-3 rules.)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnloadedPoll {}

/// The bundle whose policy the engine holds, and when it was fetched — what
/// a later poll whose policy does not load is persisted on top of.
#[derive(Debug, Clone, PartialEq)]
pub struct HeldBundle {
    /// The raw response body, verbatim.
    pub bundle: serde_json::Value,
    pub fetched_at: DateTime<Utc>,
}

/// What a record must match to be restored: the proxy's configured
/// policy-sync identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordScope {
    pub binding: String,
    pub gateway_url: String,
    pub tenant_id: String,
}

/// A record that passed every check, ready to restore.
#[derive(Debug)]
pub struct Restorable {
    pub bundle: ShieldBundleResponse,
    /// The record's bundle, verbatim — what the writer holds after a restore.
    pub raw_bundle: serde_json::Value,
    pub fetched_at: DateTime<Utc>,
    pub ordering: OrderingSnapshot,
    /// The latest poll before the restart did not load: restore a forced
    /// Enforce instead of the bundle's own posture.
    pub latest_poll_unloaded: bool,
}

/// Why a persisted record is not used. The file is always left in place.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("unreadable: {0}")]
    Unreadable(io::Error),
    #[error("not a regular file")]
    NotRegularFile,
    #[error("owned by uid {owner}, not by this process (euid {euid})")]
    NotOwned { owner: u32, euid: u32 },
    #[error("mode {mode:04o} grants group/other access (must be 0600)")]
    Permissive { mode: u32 },
    #[error("ownership and mode cannot be verified on this platform")]
    Unverifiable,
    #[error("not valid JSON: {0}")]
    InvalidJson(serde_json::Error),
    #[error("unsupported record version {0} (expected 2)")]
    UnsupportedVersion(String),
    #[error("malformed record: {0}")]
    Malformed(String),
    #[error("saved for {field} {saved:?}, but this proxy is configured for {configured:?}")]
    Mismatch {
        field: &'static str,
        saved: String,
        configured: String,
    },
    #[error("bundle does not parse: {0}")]
    Bundle(serde_json::Error),
}

/// Failure to write the record.
#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    #[error("encode: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("{op} {}: {source}", .path.display())]
    Io {
        op: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

fn io_at<'a>(op: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> SaveError + 'a {
    move |source| SaveError::Io {
        op,
        path: path.to_path_buf(),
        source,
    }
}

/// The record's path: `AGENTUM__LAST_GOOD_BUNDLE_PATH`, else
/// `${AGENTUM_POLICY_DIR:-/var/lib/agentum/policy}/proxy-last-good.json`.
/// `env` is injected (tests); blank values count as unset.
pub fn resolve_path(env: impl Fn(&str) -> Option<String>) -> PathBuf {
    let set = |key: &str| {
        env(key)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    match set(LAST_GOOD_PATH_ENV) {
        Some(path) => PathBuf::from(path),
        None => {
            PathBuf::from(set(POLICY_DIR_ENV).unwrap_or_else(|| DEFAULT_POLICY_DIR.to_string()))
                .join(LAST_GOOD_FILE_NAME)
        }
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Atomically replace `path` with `record`, mode 0600: a temp file in the
/// same directory created exclusively (`O_EXCL`) with mode 0600, written,
/// fsync'ed and renamed over `path`, then the directory is fsync'ed. A
/// missing directory is created 0700; an existing one is never chmod-ed. No
/// temp file is left behind on error.
pub fn save(path: &Path, record: &LastGoodRecord) -> Result<(), SaveError> {
    let bytes = serde_json::to_vec(record)?;
    let dir = parent_dir(path);
    ensure_dir(dir)?;
    let name = path
        .file_name()
        .map_or_else(|| LAST_GOOD_FILE_NAME.into(), |n| n.to_string_lossy());
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    // A temp left by a crashed earlier run with the same pid.
    let _ = fs::remove_file(&tmp);
    let written = write_new(&tmp, &bytes)
        .and_then(|()| fs::rename(&tmp, path).map_err(io_at("rename to", path)));
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_at("fsync directory", dir))
}

/// Create `dir` with mode 0700 when missing (missing ancestors get default
/// modes). An existing directory is left exactly as it is.
fn ensure_dir(dir: &Path) -> Result<(), SaveError> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(io_at("create directory", parent))?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(io_at("create directory", dir)(e)),
    }
}

fn write_new(tmp: &Path, bytes: &[u8]) -> Result<(), SaveError> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp).map_err(io_at("create", tmp))?;
    // The umask can only clear bits; pin exactly 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io_at("chmod", tmp))?;
    }
    f.write_all(bytes).map_err(io_at("write", tmp))?;
    f.sync_all().map_err(io_at("fsync", tmp))
}

/// Load and check the record at `path` for `scope`. `Ok(None)`: no record
/// (cold start). `Err`: the record exists but must not be used.
pub fn load(path: &Path, scope: &RecordScope) -> Result<Option<Restorable>, Refusal> {
    load_as(path, scope, effective_uid())
}

/// [`load`] for a process whose effective uid is `euid` (test seam).
pub fn load_as(path: &Path, scope: &RecordScope, euid: u32) -> Result<Option<Restorable>, Refusal> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => return Err(Refusal::NotRegularFile),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Refusal::Unreadable(e)),
    }
    let mut file = open_no_follow(path).map_err(Refusal::Unreadable)?;
    // Check the file actually opened (it may have been swapped since).
    let meta = file.metadata().map_err(Refusal::Unreadable)?;
    if !meta.file_type().is_file() {
        return Err(Refusal::NotRegularFile);
    }
    check_owner_and_mode(&meta, euid)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(Refusal::Unreadable)?;
    parse(&raw, scope).map(Some)
}

fn parse(raw: &[u8], scope: &RecordScope) -> Result<Restorable, Refusal> {
    let value: serde_json::Value = serde_json::from_slice(raw).map_err(Refusal::InvalidJson)?;
    match value.get("version") {
        Some(v) if v.as_u64() == Some(RECORD_VERSION) => {}
        other => {
            return Err(Refusal::UnsupportedVersion(
                other.map_or_else(|| "absent".to_string(), ToString::to_string),
            ))
        }
    }
    let record: LastGoodRecord =
        serde_json::from_value(value).map_err(|e| Refusal::Malformed(e.to_string()))?;
    for (field, saved, configured) in [
        ("binding", &record.binding, &scope.binding),
        ("gateway_url", &record.gateway_url, &scope.gateway_url),
        ("tenant_id", &record.tenant_id, &scope.tenant_id),
    ] {
        if saved != configured {
            return Err(Refusal::Mismatch {
                field,
                saved: saved.clone(),
                configured: configured.clone(),
            });
        }
    }
    let fetched_at = DateTime::parse_from_rfc3339(&record.fetched_at)
        .map_err(|e| Refusal::Malformed(format!("fetched_at {:?}: {e}", record.fetched_at)))?
        .with_timezone(&Utc);
    let bundle = ShieldBundleResponse::deserialize(&record.bundle).map_err(Refusal::Bundle)?;
    let latest_poll_unloaded = record.unloaded_poll.is_some();
    Ok(Restorable {
        bundle,
        raw_bundle: record.bundle,
        fetched_at,
        ordering: OrderingSnapshot {
            high_water: record.posture_high_water,
            epoch_seen: record.posture_epoch_seen,
        },
        latest_poll_unloaded,
    })
}

/// Remove the record at `path`. `Ok(true)`: a file was removed (the
/// directory is fsync'ed, best effort, so the removal survives a crash);
/// `Ok(false)`: nothing a restart could restore is there (no file, or not a
/// regular file — refused at restore anyway). `Err`: a regular file remains.
/// Unlinking needs no free space, so it works on a full disk or quota.
fn remove_record(path: &Path) -> Result<bool, SaveError> {
    match fs::remove_file(path) {
        Ok(()) => {
            let _ = fs::File::open(parent_dir(path)).and_then(|d| d.sync_all());
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_file() => Err(io_at("remove", path)(e)),
            _ => Ok(false),
        },
    }
}

/// Open for reading without following a symlink and without blocking on a
/// FIFO swapped in after the type check.
fn open_no_follow(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

#[cfg(unix)]
fn check_owner_and_mode(meta: &fs::Metadata, euid: u32) -> Result<(), Refusal> {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != euid {
        return Err(Refusal::NotOwned {
            owner: meta.uid(),
            euid,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(Refusal::Permissive { mode });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_owner_and_mode(_meta: &fs::Metadata, _euid: u32) -> Result<(), Refusal> {
    Err(Refusal::Unverifiable)
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid(2) takes no arguments, cannot fail and touches no memory.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn effective_uid() -> u32 {
    u32::MAX
}

/// Age of a record, from its `fetched_at` and the wall clock now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordAge {
    /// `now − fetched_at`; a `fetched_at` up to [`MAX_FUTURE_SKEW`] ahead
    /// counts as 0.
    Age(Duration),
    /// `fetched_at` is this far ahead of the local clock (more than
    /// [`MAX_FUTURE_SKEW`]): clock skew — do not restore Observe.
    Future(Duration),
}

pub fn record_age(fetched_at: DateTime<Utc>, now: DateTime<Utc>) -> RecordAge {
    match now.signed_duration_since(fetched_at).to_std() {
        Ok(age) => RecordAge::Age(age),
        Err(_) => {
            let ahead = fetched_at
                .signed_duration_since(now)
                .to_std()
                .unwrap_or(Duration::MAX);
            if ahead > MAX_FUTURE_SKEW {
                RecordAge::Future(ahead)
            } else {
                RecordAge::Age(Duration::ZERO)
            }
        }
    }
}

/// Content digest of a JSON value for change detection, insensitive to the
/// per-request ordering central's hash maps and sets produce: object members
/// are taken in key order, and arrays of strings (tool, capability and grant
/// sets) and `hitl_grants` lists are taken as sets. Every other array keeps
/// its order.
fn content_digest(value: &serde_json::Value) -> blake3::Hash {
    digest_value(value, false)
}

fn digest_value(value: &serde_json::Value, unordered: bool) -> blake3::Hash {
    use serde_json::Value;
    let mut h = blake3::Hasher::new();
    match value {
        Value::Null => {
            h.update(b"n");
        }
        Value::Bool(b) => {
            h.update(if *b { b"t" } else { b"f" });
        }
        Value::Number(n) => {
            h.update(b"#");
            h.update(n.to_string().as_bytes());
        }
        Value::String(s) => {
            h.update(b"s");
            h.update(s.as_bytes());
        }
        Value::Array(items) => {
            let mut parts: Vec<blake3::Hash> =
                items.iter().map(|v| digest_value(v, false)).collect();
            if unordered || items.iter().all(Value::is_string) {
                parts.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            }
            h.update(b"[");
            h.update(&parts.len().to_le_bytes());
            for part in &parts {
                h.update(part.as_bytes());
            }
        }
        Value::Object(map) => {
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_unstable_by(|a, b| a.0.cmp(b.0));
            h.update(b"{");
            h.update(&members.len().to_le_bytes());
            for (key, member) in members {
                h.update(&key.len().to_le_bytes());
                h.update(key.as_bytes());
                h.update(digest_value(member, key == HITL_GRANTS_KEY).as_bytes());
            }
        }
    }
    h.finalize()
}

/// Digest of the STATE a record persists — everything but `fetched_at`,
/// by content.
fn state_digest(record: &LastGoodRecord) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    h.update(b"record");
    h.update(content_digest(&record.bundle).as_bytes());
    match &record.unloaded_poll {
        None => {
            h.update(&[0]);
        }
        Some(UnloadedPoll {}) => {
            h.update(&[1]);
        }
    }
    match record.posture_high_water {
        None => {
            h.update(&[0]);
        }
        Some(high_water) => {
            h.update(&[1]);
            h.update(&high_water.to_le_bytes());
        }
    }
    h.update(&[u8::from(record.posture_epoch_seen)]);
    h.finalize()
}

/// Digest of the "no record" state.
fn absent_digest() -> blake3::Hash {
    blake3::hash(b"agentum.last_good.absent")
}

/// Outcome of [`LastGoodWriter::after_apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    /// The state is the one last written (and, for a poll whose policy
    /// loaded, that write is under [`SAVE_REFRESH_INTERVAL`] old).
    Unchanged,
    /// The record was written.
    Saved,
    /// Nothing has loaded since start and this poll's policy did not load
    /// either: the engine holds no persisted policy, so the record was
    /// removed — a restart starts cold, like the running proxy.
    Cleared,
    /// The write failed (retried on the next poll); `warned` = logged at
    /// WARN (at most once per [`SAVE_WARN_INTERVAL`], the rest at DEBUG);
    /// `left` = what a restart would find.
    Failed { warned: bool, left: LeftOnDisk },
}

/// What a failed save leaves on disk for a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOnDisk {
    /// The record still matches the live state: only the refresh of an
    /// unchanged state failed (its older `fetched_at` can only make a
    /// restored Observe expire earlier).
    Matching,
    /// No restorable record (the outdated one was removed, or there was
    /// none): a restart starts fail-closed (deny-all) until the first sync.
    Nothing,
    /// An outdated record that could not be removed either (e.g. a
    /// read-only filesystem): a restart would restore that OLDER state.
    Outdated,
}

/// Persists, from the policy sync loop, what the proxy enforces after each
/// parsed poll.
#[derive(Debug)]
pub struct LastGoodWriter {
    path: PathBuf,
    scope: RecordScope,
    /// The bundle whose policy the engine holds — from the last poll whose
    /// policy loaded, else the restored record's.
    held: Option<HeldBundle>,
    /// [`state_digest`] (or [`absent_digest`]) of what was last made true on
    /// disk, and when.
    last_written: Option<(blake3::Hash, Instant)>,
    last_warn: Option<Instant>,
}

impl LastGoodWriter {
    /// `held`: the bundle restored at start (`None` on a cold start).
    pub fn new(path: PathBuf, scope: RecordScope, held: Option<HeldBundle>) -> Self {
        Self {
            path,
            scope,
            held,
            last_written: None,
            last_warn: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Call after every parsed and applied 2xx poll with the raw `body`,
    /// whether its policy loaded and the posture ordering state now. The
    /// record then describes what the proxy enforces:
    /// - the policy loaded: this body, verbatim;
    /// - it did NOT load: the held bundle (the engine keeps that policy)
    ///   plus [`UnloadedPoll`] — the forced Enforce; with nothing held (no
    ///   policy loaded since start) the record is removed, so a restart
    ///   starts cold like the running proxy.
    ///
    /// Written only when that state changed since the last write (by
    /// content, see [`content_digest`]) or, for a poll whose policy loaded,
    /// when the last write is at least [`SAVE_REFRESH_INTERVAL`] old (to
    /// refresh `fetched_at`). A failure never stops the proxy; a record left
    /// outdated by one is removed (see [`LeftOnDisk`]).
    pub fn after_apply(
        &mut self,
        policy_loaded: bool,
        body: &[u8],
        ordering: OrderingSnapshot,
        now: Instant,
        now_wall: DateTime<Utc>,
    ) -> SaveOutcome {
        let bundle: serde_json::Value = match serde_json::from_slice(body) {
            Ok(bundle) => bundle,
            Err(e) => return self.failed(None, SaveError::Encode(e), now),
        };
        let target = if policy_loaded {
            self.held = Some(HeldBundle {
                bundle: bundle.clone(),
                fetched_at: now_wall,
            });
            Some(self.record(bundle, now_wall, ordering, None))
        } else {
            self.held.as_ref().map(|held| {
                self.record(
                    held.bundle.clone(),
                    held.fetched_at,
                    ordering,
                    Some(UnloadedPoll {}),
                )
            })
        };
        let digest = target.as_ref().map_or_else(absent_digest, state_digest);
        let due = match &self.last_written {
            None => true,
            Some((last, at)) => {
                *last != digest
                    || (policy_loaded
                        && now.saturating_duration_since(*at) >= SAVE_REFRESH_INTERVAL)
            }
        };
        if !due {
            return SaveOutcome::Unchanged;
        }
        let written = match &target {
            Some(record) => save(&self.path, record).map(|()| true),
            None => remove_record(&self.path),
        };
        match written {
            Ok(changed) => {
                self.last_written = Some((digest, now));
                match target {
                    Some(record) => {
                        tracing::debug!(
                            path = %self.path.display(),
                            policy_loaded,
                            unloaded_poll = record.unloaded_poll.is_some(),
                            "last-known-good record saved"
                        );
                        SaveOutcome::Saved
                    }
                    None => {
                        if changed {
                            tracing::info!(
                                path = %self.path.display(),
                                "removed the last-known-good record — no policy has loaded \
                                 since start (the latest poll's did not), so a restart starts \
                                 fail-closed like the running proxy"
                            );
                        }
                        SaveOutcome::Cleared
                    }
                }
            }
            Err(e) => self.failed(Some(digest), e, now),
        }
    }

    fn record(
        &self,
        bundle: serde_json::Value,
        fetched_at: DateTime<Utc>,
        ordering: OrderingSnapshot,
        unloaded_poll: Option<UnloadedPoll>,
    ) -> LastGoodRecord {
        LastGoodRecord {
            version: RECORD_VERSION,
            binding: self.scope.binding.clone(),
            gateway_url: self.scope.gateway_url.clone(),
            tenant_id: self.scope.tenant_id.clone(),
            fetched_at: fetched_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            posture_high_water: ordering.high_water,
            posture_epoch_seen: ordering.epoch_seen,
            bundle,
            unloaded_poll,
        }
    }

    /// A failed write of the state `digest` (`None`: not even computable).
    /// Unless the record on disk still matches that state, it is outdated —
    /// possibly weaker than what the proxy now enforces (an older posture,
    /// policy or kill switch) — so it is removed: a restart then starts
    /// fail-closed instead of restoring an OLDER state.
    fn failed(
        &mut self,
        digest: Option<blake3::Hash>,
        error: SaveError,
        now: Instant,
    ) -> SaveOutcome {
        let matching = matches!(
            (&self.last_written, digest),
            (Some((last, _)), Some(d)) if *last == d
        );
        let left = if matching {
            LeftOnDisk::Matching
        } else {
            self.last_written = None;
            match remove_record(&self.path) {
                Ok(_) => LeftOnDisk::Nothing,
                Err(_) => LeftOnDisk::Outdated,
            }
        };
        let warned = match self.last_warn {
            None => true,
            Some(at) => now.saturating_duration_since(at) >= SAVE_WARN_INTERVAL,
        };
        let consequence = match left {
            LeftOnDisk::Matching => {
                "could not refresh the last-known-good record — the saved one still matches \
                 the live state (a restored Observe would expire earlier)"
            }
            LeftOnDisk::Nothing => {
                "could not save the last-known-good record — no outdated one is left (removed \
                 if there was one), so a restart while central is unreachable starts \
                 fail-closed (deny-all) until the first sync"
            }
            LeftOnDisk::Outdated => {
                "could not save the last-known-good record nor remove the outdated one — a \
                 restart while central is unreachable would restore that OLDER policy and \
                 posture until the first sync"
            }
        };
        if warned {
            self.last_warn = Some(now);
            tracing::warn!(path = %self.path.display(), error = %error, "{consequence}");
        } else {
            tracing::debug!(path = %self.path.display(), error = %error, "{consequence}");
        }
        SaveOutcome::Failed { warned, left }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::posture::EndpointPosture;
    use agentum_pdp::engine::LocalEngine;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    const PERMIT: &str = "permit(principal, action, resource);";

    fn scope() -> RecordScope {
        RecordScope {
            binding: "device:d1".into(),
            gateway_url: "https://central.example".into(),
            tenant_id: "tenant-1".into(),
        }
    }

    /// A central response body, with a field this build does not know.
    fn body(policy: serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "agent_id": "a", "policy": policy,
            "governance_posture": "observe", "posture_epoch_ms": 100,
            "future_field": { "kept": true }
        }))
        .unwrap()
    }

    fn record(fetched_at: DateTime<Utc>) -> LastGoodRecord {
        LastGoodRecord {
            version: RECORD_VERSION,
            binding: "device:d1".into(),
            gateway_url: "https://central.example".into(),
            tenant_id: "tenant-1".into(),
            fetched_at: fetched_at.to_rfc3339_opts(SecondsFormat::Secs, true),
            posture_high_water: Some(100),
            posture_epoch_seen: true,
            bundle: serde_json::from_slice(&body(json!(PERMIT))).unwrap(),
            unloaded_poll: None,
        }
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn saved(dir: &Path, rec: &LastGoodRecord) -> PathBuf {
        let path = dir.join(LAST_GOOD_FILE_NAME);
        save(&path, rec).unwrap();
        path
    }

    /// Write `bytes` as a 0600 record file owned by this process.
    fn raw(dir: &Path, bytes: &[u8]) -> PathBuf {
        let path = dir.join(LAST_GOOD_FILE_NAME);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn on_disk(path: &Path) -> LastGoodRecord {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn save_load_round_trip_is_0600_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let t = Utc::now();
        let path = saved(dir.path(), &record(t));
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(entries(dir.path()), vec![LAST_GOOD_FILE_NAME.to_string()]);

        // Overwriting keeps 0600 and leaves no temp behind either.
        let mut second = record(t);
        second.posture_high_water = Some(200);
        save(&path, &second).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(entries(dir.path()), vec![LAST_GOOD_FILE_NAME.to_string()]);
        // The raw body round-trips verbatim, unknown fields included.
        assert_eq!(on_disk(&path), second);
        assert_eq!(
            on_disk(&path).bundle["future_field"],
            json!({ "kept": true })
        );

        let got = load(&path, &scope()).unwrap().expect("restorable");
        assert_eq!(got.bundle.policy.as_deref(), Some(PERMIT));
        assert_eq!(got.fetched_at.timestamp(), t.timestamp());
        assert_eq!(
            got.ordering,
            OrderingSnapshot {
                high_water: Some(200),
                epoch_seen: true
            }
        );
    }

    #[test]
    fn save_creates_a_missing_dir_0700_but_never_chmods_an_existing_one() {
        let root = tempfile::tempdir().unwrap();
        let fresh = root.path().join("policy");
        save(&fresh.join(LAST_GOOD_FILE_NAME), &record(Utc::now())).unwrap();
        assert_eq!(mode_of(&fresh), 0o700);

        let shared = root.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        save(&shared.join(LAST_GOOD_FILE_NAME), &record(Utc::now())).unwrap();
        assert_eq!(
            mode_of(&shared),
            0o755,
            "an existing directory is never chmod-ed"
        );
    }

    #[test]
    fn failed_save_leaves_no_temp_behind() {
        // A directory squatting on the target: the rename fails after the
        // temp file was fully written.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        fs::create_dir(&path).unwrap();
        let err = save(&path, &record(Utc::now())).unwrap_err();
        assert!(
            matches!(
                err,
                SaveError::Io {
                    op: "rename to",
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(entries(dir.path()), vec![LAST_GOOD_FILE_NAME.to_string()]);
    }

    #[test]
    fn missing_record_is_a_cold_start() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(&dir.path().join(LAST_GOOD_FILE_NAME), &scope())
            .unwrap()
            .is_none());
    }

    #[test]
    fn refuses_an_unreadable_record() {
        // A path through a regular file (ENOTDIR).
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        let err = load(&file.join(LAST_GOOD_FILE_NAME), &scope()).unwrap_err();
        assert!(matches!(err, Refusal::Unreadable(_)), "{err}");
    }

    #[test]
    fn refuses_anything_but_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        fs::create_dir(&real_dir).unwrap();
        let real = saved(&real_dir, &record(Utc::now()));

        // A symlink to a valid record.
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = load(&link, &scope()).unwrap_err();
        assert!(matches!(err, Refusal::NotRegularFile), "{err}");

        // A directory.
        let err = load(&real_dir, &scope()).unwrap_err();
        assert!(matches!(err, Refusal::NotRegularFile), "{err}");

        // A FIFO: refused without blocking on it.
        let fifo = dir.path().join("fifo.json");
        let c_path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path for the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let err = load(&fifo, &scope()).unwrap_err();
        assert!(matches!(err, Refusal::NotRegularFile), "{err}");
    }

    #[test]
    fn refuses_a_record_not_owned_by_the_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path(), &record(Utc::now()));
        let me = effective_uid();
        assert!(load_as(&path, &scope(), me).unwrap().is_some());
        let err = load_as(&path, &scope(), me.wrapping_add(1)).unwrap_err();
        assert!(
            matches!(err, Refusal::NotOwned { owner, .. } if owner == me),
            "{err}"
        );
    }

    #[test]
    fn refuses_group_or_other_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path(), &record(Utc::now()));
        for mode in [0o640, 0o604, 0o620, 0o602, 0o644, 0o666, 0o610] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let err = load(&path, &scope()).unwrap_err();
            assert!(matches!(err, Refusal::Permissive { .. }), "{mode:o}: {err}");
        }
        // Owner-only (even read-only) is fine.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load(&path, &scope()).unwrap().is_some());
    }

    #[test]
    fn refuses_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = raw(dir.path(), b"{\"version\": 1, \"binding\": ");
        let err = load(&path, &scope()).unwrap_err();
        assert!(matches!(err, Refusal::InvalidJson(_)), "{err}");
    }

    #[test]
    fn refuses_another_version() {
        for version in [json!(1), json!(3), json!(0), json!("2"), json!(null)] {
            let dir = tempfile::tempdir().unwrap();
            let mut rec = serde_json::to_value(record(Utc::now())).unwrap();
            rec["version"] = version.clone();
            let path = raw(dir.path(), &serde_json::to_vec(&rec).unwrap());
            let err = load(&path, &scope()).unwrap_err();
            assert!(
                matches!(err, Refusal::UnsupportedVersion(_)),
                "{version}: {err}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let mut rec = serde_json::to_value(record(Utc::now())).unwrap();
        rec.as_object_mut().unwrap().remove("version");
        let path = raw(dir.path(), &serde_json::to_vec(&rec).unwrap());
        assert!(matches!(
            load(&path, &scope()).unwrap_err(),
            Refusal::UnsupportedVersion(_)
        ));
    }

    #[test]
    fn refuses_a_record_saved_for_another_binding_gateway_or_tenant() {
        type Mutate = fn(&mut LastGoodRecord);
        let cases: [(&str, Mutate); 4] = [
            ("binding", |r| r.binding = "device:other".into()),
            ("binding", |r| r.binding = "agent:d1".into()),
            ("gateway_url", |r| {
                r.gateway_url = "https://central.example/".into()
            }),
            ("tenant_id", |r| r.tenant_id = String::new()),
        ];
        for (field, mutate) in cases {
            let dir = tempfile::tempdir().unwrap();
            let mut rec = record(Utc::now());
            mutate(&mut rec);
            let path = saved(dir.path(), &rec);
            match load(&path, &scope()) {
                Err(Refusal::Mismatch { field: f, .. }) => assert_eq!(f, field),
                other => panic!("{field}: expected a mismatch, got {other:?}"),
            }
            assert!(path.exists(), "a refused record is left in place");
        }
    }

    #[test]
    fn refuses_a_bundle_that_does_not_parse() {
        for bundle in [
            json!({ "agent_id": 5 }),
            json!("text"),
            json!({ "declared_tools": 1 }),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut rec = record(Utc::now());
            rec.bundle = bundle.clone();
            let path = saved(dir.path(), &rec);
            let err = load(&path, &scope()).unwrap_err();
            assert!(matches!(err, Refusal::Bundle(_)), "{bundle}: {err}");
        }
    }

    #[test]
    fn refuses_a_malformed_record() {
        let dir = tempfile::tempdir().unwrap();
        let mut rec = record(Utc::now());
        rec.fetched_at = "yesterday".into();
        let err = load(&saved(dir.path(), &rec), &scope()).unwrap_err();
        assert!(matches!(err, Refusal::Malformed(_)), "{err}");

        let dir = tempfile::tempdir().unwrap();
        let mut value = serde_json::to_value(record(Utc::now())).unwrap();
        value["posture_epoch_seen"] = json!("yes");
        let path = raw(dir.path(), &serde_json::to_vec(&value).unwrap());
        assert!(matches!(
            load(&path, &scope()).unwrap_err(),
            Refusal::Malformed(_)
        ));
    }

    #[test]
    fn record_age_counts_small_future_skew_as_zero() {
        let now = Utc::now();
        let secs = |s: i64| chrono::TimeDelta::seconds(s);
        assert_eq!(
            record_age(now - secs(600), now),
            RecordAge::Age(Duration::from_secs(600))
        );
        assert_eq!(record_age(now, now), RecordAge::Age(Duration::ZERO));
        assert_eq!(
            record_age(now + secs(60), now),
            RecordAge::Age(Duration::ZERO)
        );
        assert_eq!(
            record_age(now + secs(300), now),
            RecordAge::Age(Duration::ZERO)
        );
        assert_eq!(
            record_age(now + secs(301), now),
            RecordAge::Future(Duration::from_secs(301))
        );
    }

    #[test]
    fn path_follows_the_override_then_the_policy_dir() {
        fn env_of(
            pairs: &'static [(&'static str, &'static str)],
        ) -> impl Fn(&str) -> Option<String> {
            move |k| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| (*v).to_string())
            }
        }
        assert_eq!(
            resolve_path(env_of(&[])),
            PathBuf::from("/var/lib/agentum/policy/proxy-last-good.json")
        );
        assert_eq!(
            resolve_path(env_of(&[(POLICY_DIR_ENV, "/srv/policy")])),
            PathBuf::from("/srv/policy/proxy-last-good.json")
        );
        assert_eq!(
            resolve_path(env_of(&[
                (POLICY_DIR_ENV, "/srv/policy"),
                (LAST_GOOD_PATH_ENV, "/tmp/lkg.json")
            ])),
            PathBuf::from("/tmp/lkg.json")
        );
        assert_eq!(
            resolve_path(env_of(&[(POLICY_DIR_ENV, " "), (LAST_GOOD_PATH_ENV, "")])),
            PathBuf::from("/var/lib/agentum/policy/proxy-last-good.json"),
            "blank values count as unset"
        );
    }

    /// The bodies go through the real apply step, as in the sync loop.
    fn apply(body: &[u8], engine: &LocalEngine, live: &EndpointPosture) -> bool {
        let parsed: ShieldBundleResponse = serde_json::from_slice(body).unwrap();
        parsed
            .load_into(engine, None, live, "device:d1")
            .policy_loaded
    }

    /// A poll body at `epoch`.
    fn poll_body(policy: serde_json::Value, posture: &str, epoch: i64) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "agent_id": "a", "policy": policy,
            "governance_posture": posture, "posture_epoch_ms": epoch
        }))
        .unwrap()
    }

    fn json_of(raw: &[u8]) -> serde_json::Value {
        serde_json::from_slice(raw).unwrap()
    }

    /// Make the next [`save`] into `dir` fail while leaving any record in
    /// place: a directory squats on the writer's temp-file name.
    fn squat_temp(dir: &Path) -> PathBuf {
        let tmp = dir.join(format!(".{LAST_GOOD_FILE_NAME}.tmp.{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        tmp
    }

    #[test]
    fn a_loaded_poll_is_persisted_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let engine = LocalEngine::new();
        let live = EndpointPosture::enforce();
        let (t0, wall) = (Instant::now(), Utc::now());

        let good = body(json!(PERMIT));
        let loaded = apply(&good, &engine, &live);
        let got = writer.after_apply(loaded, &good, live.ordering_snapshot(), t0, wall);
        assert_eq!(got, SaveOutcome::Saved);
        let rec = on_disk(&path);
        assert_eq!(rec.bundle, json_of(&good));
        assert_eq!(rec.unloaded_poll, None);
        assert_eq!(
            (
                rec.binding.as_str(),
                rec.gateway_url.as_str(),
                rec.tenant_id.as_str()
            ),
            ("device:d1", "https://central.example", "tenant-1")
        );
        assert_eq!(
            (rec.posture_high_water, rec.posture_epoch_seen),
            (Some(100), true)
        );
        assert_eq!(
            rec.fetched_at,
            wall.to_rfc3339_opts(SecondsFormat::Secs, true)
        );
        let got = load(&path, &scope()).unwrap().expect("restorable");
        assert!(!got.latest_poll_unloaded);
        assert_eq!(got.raw_bundle, json_of(&good));
    }

    /// A poll whose policy does NOT load (no policy text, or text the engine
    /// rejects) leaves the engine on the held policy but forces Enforce —
    /// the record must say so, with the raised ordering, or a restart would
    /// bring back the older, weaker state.
    #[test]
    fn an_unloaded_poll_persists_forced_enforce_on_the_held_bundle() {
        for unloadable in [serde_json::Value::Null, json!("forbid(((")] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(LAST_GOOD_FILE_NAME);
            let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
            let engine = LocalEngine::new();
            let live = EndpointPosture::enforce();
            let t0 = Instant::now();
            let wall = Utc::now();

            let good = poll_body(json!(PERMIT), "observe", 100);
            assert!(apply(&good, &engine, &live));
            assert_eq!(
                writer.after_apply(true, &good, live.ordering_snapshot(), t0, wall),
                SaveOutcome::Saved
            );

            let bad = poll_body(unloadable.clone(), "observe", 200);
            assert!(!apply(&bad, &engine, &live), "{unloadable}");
            let later = wall + chrono::TimeDelta::seconds(30);
            let at = t0 + Duration::from_secs(30);
            assert_eq!(
                writer.after_apply(false, &bad, live.ordering_snapshot(), at, later),
                SaveOutcome::Saved,
                "{unloadable}"
            );
            let rec = on_disk(&path);
            assert_eq!(rec.bundle, json_of(&good), "the held policy stays");
            assert_eq!(
                rec.fetched_at,
                wall.to_rfc3339_opts(SecondsFormat::Secs, true),
                "fetched_at stays the held bundle's"
            );
            assert_eq!(rec.unloaded_poll, Some(UnloadedPoll {}));
            assert_eq!(
                (rec.posture_high_water, rec.posture_epoch_seen),
                (Some(200), true),
                "the ordering the running proxy now has"
            );
            let got = load(&path, &scope()).unwrap().expect("restorable");
            assert!(got.latest_poll_unloaded, "forced enforce");

            // The same unloaded poll again: unchanged, and never "refreshed".
            let much_later = t0 + Duration::from_secs(3_600);
            assert_eq!(
                writer.after_apply(false, &bad, live.ordering_snapshot(), much_later, later),
                SaveOutcome::Unchanged
            );

            // The next poll whose policy loads drops the overlay.
            assert!(apply(&good, &engine, &live));
            assert_eq!(
                writer.after_apply(true, &good, live.ordering_snapshot(), much_later, later),
                SaveOutcome::Saved
            );
            let rec = on_disk(&path);
            assert_eq!(rec.unloaded_poll, None);
            assert_eq!(rec.posture_high_water, Some(200));
        }
    }

    /// With no policy held (nothing loaded since start) an unloaded poll
    /// leaves the engine without a persisted policy: an older record (e.g.
    /// from before the restart) is removed, so a restart starts cold too.
    #[test]
    fn an_unloaded_poll_with_nothing_held_clears_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = saved(dir.path(), &record(Utc::now()));
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let bad = poll_body(serde_json::Value::Null, "observe", 300);
        let (t0, wall) = (Instant::now(), Utc::now());
        assert_eq!(
            writer.after_apply(false, &bad, OrderingSnapshot::default(), t0, wall),
            SaveOutcome::Cleared
        );
        assert!(!path.exists());
        assert_eq!(
            writer.after_apply(false, &bad, OrderingSnapshot::default(), t0, wall),
            SaveOutcome::Unchanged
        );
        // The first poll whose policy loads writes a fresh record.
        let good = poll_body(json!(PERMIT), "enforce", 300);
        assert_eq!(
            writer.after_apply(true, &good, OrderingSnapshot::default(), t0, wall),
            SaveOutcome::Saved
        );
        assert_eq!(on_disk(&path).bundle, json_of(&good));
    }

    /// The bundle restored at start is held: an unloaded first poll is
    /// persisted on top of it.
    #[test]
    fn a_restored_bundle_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let fetched_at = Utc::now() - chrono::TimeDelta::minutes(10);
        let path = saved(dir.path(), &record(fetched_at));
        let restored = load(&path, &scope()).unwrap().expect("restorable");
        let held = HeldBundle {
            bundle: restored.raw_bundle,
            fetched_at: restored.fetched_at,
        };
        let mut writer = LastGoodWriter::new(path.clone(), scope(), Some(held));
        let bad = poll_body(serde_json::Value::Null, "observe", 100);
        let ordering = OrderingSnapshot {
            high_water: Some(100),
            epoch_seen: true,
        };
        assert_eq!(
            writer.after_apply(false, &bad, ordering, Instant::now(), Utc::now()),
            SaveOutcome::Saved
        );
        let rec = on_disk(&path);
        assert_eq!(rec.bundle, record(fetched_at).bundle);
        assert_eq!(rec.fetched_at, record(fetched_at).fetched_at);
        assert!(rec.unloaded_poll.is_some());
    }

    /// R23: a record written before R23 (version 1, carrying the Gate-3
    /// rules of an unloaded poll) is refused — the proxy starts cold, as for
    /// any version mismatch, and the first sync loads the live bundle.
    #[test]
    fn refuses_a_pre_r23_record_with_gate3_rules() {
        let dir = tempfile::tempdir().unwrap();
        let mut rec = serde_json::to_value(record(Utc::now())).unwrap();
        rec["version"] = json!(1);
        rec["unloaded_poll"] = json!({
            "argument_blocklist": [{ "tool_name": "Bash", "pattern": "rm", "severity": "block" }]
        });
        let path = raw(dir.path(), &serde_json::to_vec(&rec).unwrap());
        let err = load(&path, &scope()).unwrap_err();
        assert!(matches!(err, Refusal::UnsupportedVersion(_)), "{err}");
    }

    /// A failed write of a CHANGED state (here: the agent was suspended)
    /// removes the outdated record — a restart then starts cold instead of
    /// restoring the older, weaker state — and the next poll retries.
    #[test]
    fn failed_save_of_a_changed_state_removes_the_outdated_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let ord = OrderingSnapshot::default();
        let (t0, wall) = (Instant::now(), Utc::now());
        let active = body(json!(PERMIT));
        assert_eq!(
            writer.after_apply(true, &active, ord, t0, wall),
            SaveOutcome::Saved
        );

        let mut suspended = json_of(&active);
        suspended["agent_status"] = json!("suspended");
        let suspended = serde_json::to_vec(&suspended).unwrap();
        let squat = squat_temp(dir.path());
        assert_eq!(
            writer.after_apply(true, &suspended, ord, t0, wall),
            SaveOutcome::Failed {
                warned: true,
                left: LeftOnDisk::Nothing
            }
        );
        assert!(!path.exists(), "the outdated record is removed");
        assert!(load(&path, &scope()).unwrap().is_none(), "cold restart");

        // Retried on the next poll once the disk recovers.
        fs::remove_dir(&squat).unwrap();
        assert_eq!(
            writer.after_apply(true, &suspended, ord, t0, wall),
            SaveOutcome::Saved
        );
        assert_eq!(on_disk(&path).bundle["agent_status"], json!("suspended"));
    }

    /// Only the 5-min refresh of an UNCHANGED state failed: the record still
    /// matches the live state (its older `fetched_at` can only make a
    /// restored Observe expire earlier), so it is kept.
    #[test]
    fn failed_refresh_keeps_a_record_that_still_matches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let ord = OrderingSnapshot::default();
        let (t0, wall) = (Instant::now(), Utc::now());
        let a = body(json!(PERMIT));
        assert_eq!(
            writer.after_apply(true, &a, ord, t0, wall),
            SaveOutcome::Saved
        );
        let before = fs::read(&path).unwrap();
        squat_temp(dir.path());
        let refresh = t0 + SAVE_REFRESH_INTERVAL;
        assert_eq!(
            writer.after_apply(true, &a, ord, refresh, wall),
            SaveOutcome::Failed {
                warned: true,
                left: LeftOnDisk::Matching
            }
        );
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    /// A save that cannot even remove the outdated record says so (a
    /// restart would restore the older state).
    #[test]
    fn failed_save_that_cannot_remove_reports_the_outdated_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let ord = OrderingSnapshot::default();
        let (t0, wall) = (Instant::now(), Utc::now());
        assert_eq!(
            writer.after_apply(true, &body(json!(PERMIT)), ord, t0, wall),
            SaveOutcome::Saved
        );
        // A read-only directory: neither the temp file nor the unlink works.
        squat_temp(dir.path());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let changed = body(json!("forbid(principal, action, resource);"));
        let got = writer.after_apply(true, &changed, ord, t0, wall);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        if effective_uid() == 0 {
            // root ignores directory permissions: the unlink succeeded.
            assert_eq!(
                got,
                SaveOutcome::Failed {
                    warned: true,
                    left: LeftOnDisk::Nothing
                }
            );
        } else {
            assert_eq!(
                got,
                SaveOutcome::Failed {
                    warned: true,
                    left: LeftOnDisk::Outdated
                }
            );
            assert!(path.exists());
        }
    }

    /// Central builds hash maps and sets per request, so an unchanged
    /// bundle arrives with members and set elements in another order: that
    /// is not a change. Order-significant arrays (the `argument_blocklist` a
    /// pre-finalize central still sends, verbatim) and real
    /// value changes are.
    #[test]
    fn throttle_compares_content_not_member_or_set_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let ord = OrderingSnapshot::default();
        let (t0, wall) = (Instant::now(), Utc::now());
        let at = |s: u64| t0 + Duration::from_secs(s);
        let grant = |tool: &str| json!({ "tool": tool, "args_hash": "h", "expires_at": "x" });
        let rule = |p: &str| json!({ "tool_name": "Bash", "pattern": p, "severity": "block" });
        let bundle = |caps: serde_json::Value,
                      tools: serde_json::Value,
                      grants: serde_json::Value,
                      rules: serde_json::Value| {
            serde_json::to_vec(&json!({
                "agent_id": "a", "policy": PERMIT, "capabilities": caps,
                "declared_tools": tools, "hitl_grants": grants,
                "argument_blocklist": rules,
                "mcp_granted_tools": { "s1": ["t1", "t2"], "s2": ["t3"] }
            }))
            .unwrap()
        };
        let first = bundle(
            json!({ "cap.a": true, "cap.b": false }),
            json!(["bash", "curl", "git"]),
            json!([grant("bash"), grant("git")]),
            json!([rule("rm -rf"), rule("curl")]),
        );
        let reordered = serde_json::to_vec(&json!({
            "mcp_granted_tools": { "s2": ["t3"], "s1": ["t2", "t1"] },
            "argument_blocklist": [rule("rm -rf"), rule("curl")],
            "hitl_grants": [grant("git"), grant("bash")],
            "declared_tools": ["git", "bash", "curl"],
            "capabilities": { "cap.b": false, "cap.a": true },
            "policy": PERMIT, "agent_id": "a"
        }))
        .unwrap();
        assert_ne!(first, reordered, "different bytes");
        assert_eq!(
            writer.after_apply(true, &first, ord, at(0), wall),
            SaveOutcome::Saved
        );
        assert_eq!(
            writer.after_apply(true, &reordered, ord, at(30), wall),
            SaveOutcome::Unchanged
        );

        // Object-array order is significant; so is any value change.
        let changes = [
            bundle(
                json!({ "cap.a": true, "cap.b": false }),
                json!(["bash", "curl", "git"]),
                json!([grant("bash"), grant("git")]),
                json!([rule("curl"), rule("rm -rf")]),
            ),
            bundle(
                json!({ "cap.a": true, "cap.b": true }),
                json!(["bash", "curl", "git"]),
                json!([grant("bash"), grant("git")]),
                json!([rule("rm -rf"), rule("curl")]),
            ),
            bundle(
                json!({ "cap.a": true, "cap.b": false }),
                json!(["bash", "curl"]),
                json!([grant("bash"), grant("git")]),
                json!([rule("rm -rf"), rule("curl")]),
            ),
            bundle(
                json!({ "cap.a": true, "cap.b": false }),
                json!(["bash", "curl", "git"]),
                json!([grant("bash")]),
                json!([rule("rm -rf"), rule("curl")]),
            ),
        ];
        for (i, changed) in changes.iter().enumerate() {
            assert_eq!(
                writer.after_apply(true, changed, ord, at(60), wall),
                SaveOutcome::Saved,
                "change {i}"
            );
            assert_eq!(
                writer.after_apply(true, &first, ord, at(60), wall),
                SaveOutcome::Saved,
                "back from change {i}"
            );
        }

        // An ordering change alone is a change too.
        let raised = OrderingSnapshot {
            high_water: Some(1),
            epoch_seen: true,
        };
        assert_eq!(
            writer.after_apply(true, &first, raised, at(60), wall),
            SaveOutcome::Saved
        );
    }

    #[test]
    fn content_digest_distinguishes_values_and_types() {
        let distinct = [
            json!(null),
            json!(false),
            json!(true),
            json!(0),
            json!("0"),
            json!([]),
            json!({}),
            json!(["a", "b"]),
            json!(["ab"]),
            json!([["a"], ["b"]]),
            json!([["b"], ["a"]]),
            json!({ "a": "b" }),
            json!({ "ab": "" }),
            json!({ "a": ["b"] }),
        ];
        for (i, a) in distinct.iter().enumerate() {
            for (j, b) in distinct.iter().enumerate() {
                assert_eq!(content_digest(a) == content_digest(b), i == j, "{a} vs {b}");
            }
        }
        // Duplicates in a set-like array still count.
        assert_ne!(
            content_digest(&json!(["a", "a"])),
            content_digest(&json!(["a"]))
        );
    }

    #[test]
    fn save_throttle_writes_on_change_or_every_five_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(LAST_GOOD_FILE_NAME);
        let mut writer = LastGoodWriter::new(path.clone(), scope(), None);
        let ord = OrderingSnapshot::default();
        let (t0, wall0) = (Instant::now(), Utc::now());
        let at = |s: u64| t0 + Duration::from_secs(s);
        let wall = |s: i64| wall0 + chrono::TimeDelta::seconds(s);
        let stamp = |s: i64| wall(s).to_rfc3339_opts(SecondsFormat::Secs, true);
        let a = body(json!(PERMIT));
        let b = body(json!("forbid(principal, action, resource);"));

        assert_eq!(
            writer.after_apply(true, &a, ord, at(0), wall(0)),
            SaveOutcome::Saved
        );
        assert_eq!(
            writer.after_apply(true, &a, ord, at(30), wall(30)),
            SaveOutcome::Unchanged
        );
        assert_eq!(
            writer.after_apply(true, &a, ord, at(299), wall(299)),
            SaveOutcome::Unchanged
        );
        assert_eq!(on_disk(&path).fetched_at, stamp(0));
        // Unchanged body: rewritten once the last write is 5 min old.
        assert_eq!(
            writer.after_apply(true, &a, ord, at(300), wall(300)),
            SaveOutcome::Saved
        );
        assert_eq!(on_disk(&path).fetched_at, stamp(300));
        // A changed body is written at once.
        assert_eq!(
            writer.after_apply(true, &b, ord, at(301), wall(301)),
            SaveOutcome::Saved
        );
        assert_eq!(
            on_disk(&path).bundle["policy"],
            json!("forbid(principal, action, resource);")
        );
        assert_eq!(
            writer.after_apply(true, &b, ord, at(302), wall(302)),
            SaveOutcome::Unchanged
        );
    }

    #[test]
    fn save_failures_warn_at_most_every_five_minutes() {
        // The record's directory cannot be created: its parent is a file.
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").unwrap();
        let mut writer = LastGoodWriter::new(
            blocker.join("policy").join(LAST_GOOD_FILE_NAME),
            scope(),
            None,
        );
        let ord = OrderingSnapshot::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let a = body(json!(PERMIT));
        let wall = Utc::now();

        // Nothing can exist under a file: a restart would start cold.
        let failed = |warned| SaveOutcome::Failed {
            warned,
            left: LeftOnDisk::Nothing,
        };
        assert_eq!(writer.after_apply(true, &a, ord, at(0), wall), failed(true));
        // Retried on every poll (never throttled as written), WARN rate-limited.
        assert_eq!(
            writer.after_apply(true, &a, ord, at(30), wall),
            failed(false)
        );
        assert_eq!(
            writer.after_apply(true, &a, ord, at(299), wall),
            failed(false)
        );
        assert_eq!(
            writer.after_apply(true, &a, ord, at(300), wall),
            failed(true)
        );
        assert_eq!(
            writer.after_apply(true, &a, ord, at(330), wall),
            failed(false)
        );
    }
}
