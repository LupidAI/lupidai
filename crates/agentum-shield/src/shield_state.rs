//! Transactional state for Shield install/uninstall.
//!
//! Every observable change Shield makes during attach — CA installed into
//! the system trust store, `/etc/environment` lines appended, iptables
//! rules inserted, BPF programs attached, cgroups created — records a
//! `ShieldAction` token in a JSON state file at
//! `/var/lib/agentum/shield-state.json`.
//!
//! Why this exists:
//! 1. **Crash recovery.** If Shield exits abnormally (SIGKILL, OOM, host
//!    reboot mid-install), the state file is the only reliable record of
//!    what got installed. The next `shield --stop` or `--recover` reads
//!    the file and reverses whatever was left behind. Regex-scraping
//!    `iptables -L` is not a substitute; peer products write identical
//!    rules and we would false-match.
//! 2. **Auto-rollback on partial failure.** If the 4th install step
//!    fails, steps 1–3 must come back out in LIFO order. Without a
//!    receipt we either leave the host half-configured (Shield's direct
//!    contract violation: "never cause service disruption") or we
//!    over-remove and blow away a peer product's state.
//! 3. **Idempotency.** Re-running install after a successful install
//!    must not stack duplicate rules. The state file lets Shield detect
//!    a previous install and either refuse or cleanly supersede.
//!
//! Format: newline-delimited JSON is NOT used — we want one atomic write
//! per state change (to survive SIGKILL), and rewriting the whole file
//! via `tempfile + rename(2)` is the cheapest way to keep readers that
//! might open mid-write from seeing torn content.
//!
//! Threading model: `ShieldState` is not itself shared; callers wrap it
//! in `Arc<Mutex<_>>` if they need concurrent recording. The install path
//! in Shield is single-threaded today so we don't pay that cost by
//! default.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Default location for the Shield state file. `/var/lib/agentum/` is the
/// standard FHS spot for persistent application state that must survive
/// reboots but is not user-editable. We create the directory on first
/// write; callers that must override (tests, packaged installs with
/// alternate prefixes) use `ShieldState::new_at`.
pub const DEFAULT_STATE_PATH: &str = "/var/lib/agentum/shield-state.json";

/// Every reversible side-effect Shield can take. New variants MUST come
/// with a rollback branch in `Action::rollback`. The `token` on the
/// wrapping `RecordedAction` is what the operator / `--stop` uses to
/// address a single action if they ever need manual surgery.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Agentum CA certificate installed into the system trust store at
    /// `path`. Rollback: delete the file and run `update-ca-*`.
    CaInstall { path: PathBuf, distro_tool: String },

    /// `/etc/environment` had lines appended with a sentinel marker.
    /// Rollback: strip lines starting with `marker`.
    EnvFileAppend { path: PathBuf, marker: String },

    /// iptables rule inserted. `args` is the exact argv used to add, so
    /// rollback just swaps `-A`/`-I` for `-D`.
    IptablesRule { binary: String, args: Vec<String> },

    /// BPF program attached to a cgroup. Rollback: detach via bpftool or
    /// the gateway shutdown path. Recorded primarily so operators can
    /// see what is live; the actual detach is usually done by
    /// terminating the owning process (the gateway).
    BpfAttach {
        program_name: String,
        cgroup_path: PathBuf,
    },

    /// Cgroup directory created under `/sys/fs/cgroup`. Rollback: rmdir
    /// if empty; refuse otherwise (peer processes may have moved in).
    CgroupCreate { path: PathBuf },

    /// Systemd unit file written at `path`. Rollback: `systemctl stop/
    /// disable` + `rm path` + `daemon-reload`.
    SystemdUnit { path: PathBuf, unit_name: String },

    /// System user created via `useradd`. Rollback is deliberately NOT
    /// `userdel` — deleting a user that other services (or cron jobs,
    /// or files) depend on can break unrelated systems. We only record
    /// for audit visibility.
    SystemdUserCreate { username: String },

    /// nftables table created. Owns its own namespace
    /// (`table <family> <name>`) so rollback is a single
    /// `nft delete table <family> <name>` — cannot touch peer tables
    /// that any other product may have installed.
    NftTable { family: String, name: String },

    /// Enrolled device identity persisted on disk. Recording this
    /// in the state journal means a clean uninstall (LIFO rollback)
    /// removes `identity_path`, so a re-install on the same host yields
    /// a fresh device row in central rather than silently re-using the
    /// stale UUID from the previous install. `tenant_id` is journaled
    /// for diagnostics — the actual rollback is just the file delete.
    DeviceIdentity {
        device_id: String,
        tenant_id: String,
        identity_path: PathBuf,
    },
}

/// Lifecycle category for a recorded action.
///
/// The journal distinguishes between *install state* — netfilter
/// rules, cgroup mounts, CA trust-store edits, etc., which come and go
/// with every `intercept.sh start/stop` — and *enrollment state* such as
/// the persisted device identity that must outlive any interceptor
/// lifecycle op. `agentum-shield netfilter uninstall` (invoked from
/// `intercept.sh start → cleanup_iptables`) only rolls back `Ephemeral`
/// records; `agentum-shield uninstall --purge` walks everything.
///
/// `Default = Ephemeral` so on-disk state files written without a
/// `lifecycle` field deserialize with the conservative legacy behavior:
/// every legacy record continues to roll back when the interceptor stops,
/// which matches what was happening before. Only `DeviceIdentity` and
/// `SystemdUserCreate` records will be re-tagged as `Persistent` once
/// they're re-recorded after the upgrade (the identity-write is
/// idempotent so this is self-healing).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ActionLifecycle {
    /// Install-time side effect. Reverted on every interceptor stop.
    #[default]
    Ephemeral,
    /// Enrollment / one-shot install artifact that must survive
    /// interceptor stop/start. Only reverted on `--purge`.
    Persistent,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordedAction {
    /// Stable identifier for this specific action. Kept across restarts
    /// so an operator can reference "rollback only token X".
    pub token: String,
    /// RFC 3339 timestamp of when Shield performed the action.
    pub ts: String,
    /// Lifecycle discriminant. `#[serde(default)]` so state files
    /// written without a `lifecycle` field deserialize as
    /// `Ephemeral` — preserving the legacy "rollback_all takes
    /// everything" behavior for legacy records.
    #[serde(default)]
    pub lifecycle: ActionLifecycle,
    #[serde(flatten)]
    pub action: Action,
}

/// Central mapping from `Action` variant to the lifecycle category every
/// `record()` should use. Kept as an exhaustive match so the compiler
/// fails the build if a new `Action` variant ever ships without an
/// explicit lane assignment.
fn default_lifecycle(action: &Action) -> ActionLifecycle {
    match action {
        // Enrollment / install-once artifacts — survive interceptor
        // lifecycle ops, only removed on `--purge`.
        Action::DeviceIdentity { .. } => ActionLifecycle::Persistent,
        Action::SystemdUserCreate { .. } => ActionLifecycle::Persistent,
        // Everything else is install-time state — netfilter, cgroup,
        // bpf, ca, env, systemd unit, nft table. These come and go on
        // every interceptor start/stop and must roll back on
        // `netfilter uninstall`.
        Action::CaInstall { .. }
        | Action::EnvFileAppend { .. }
        | Action::IptablesRule { .. }
        | Action::BpfAttach { .. }
        | Action::CgroupCreate { .. }
        | Action::SystemdUnit { .. }
        | Action::NftTable { .. } => ActionLifecycle::Ephemeral,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldState {
    pub schema_version: u32,
    pub started_at: String,
    pub pid: u32,
    pub actions: Vec<RecordedAction>,

    /// Path the state is persisted to. Serde-skipped so the on-disk
    /// payload is portable across prefixes.
    #[serde(skip)]
    path: PathBuf,
}

const SCHEMA_VERSION: u32 = 1;

impl ShieldState {
    /// Fresh state at the default path. Most callers want this.
    pub fn new() -> Self {
        Self::new_at(PathBuf::from(DEFAULT_STATE_PATH))
    }

    /// Fresh state at a caller-specified path (packaged installs, tests).
    pub fn new_at(path: PathBuf) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            started_at: chrono::Utc::now().to_rfc3339(),
            pid: std::process::id(),
            actions: Vec::new(),
            path,
        }
    }

    /// Load a persisted state file, or fall back to a fresh state if the
    /// file is missing. Schema-mismatch and parse errors are hard errors
    /// — we would rather refuse to start than operate against a state
    /// file we can't reliably rewrite.
    // reason: pub API used by Linux startup paths and tests; macOS/Windows
    // builds don't currently exercise it.
    #[allow(dead_code)]
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Ok(Self::new_at(path));
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("read state file {}", path.display()))?;
        let mut state: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse state file {}", path.display()))?;
        if state.schema_version != SCHEMA_VERSION {
            anyhow::bail!(
                "state file {} is schema v{}, this build understands v{}",
                path.display(),
                state.schema_version,
                SCHEMA_VERSION,
            );
        }
        state.path = path;
        Ok(state)
    }

    /// Append an action and durably flush. Allocates a token + timestamp,
    /// appends to the in-memory vec, rewrites the file atomically via
    /// tempfile + rename, and fsyncs. Cost is ~1 ms; we accept that for
    /// crash-safety since install is a one-shot operation.
    pub fn record(&mut self, action: Action) -> Result<&RecordedAction> {
        let lifecycle = default_lifecycle(&action);
        let recorded = RecordedAction {
            token: Uuid::new_v4().to_string(),
            ts: chrono::Utc::now().to_rfc3339(),
            lifecycle,
            action,
        };
        self.actions.push(recorded);
        self.flush()?;
        Ok(self.actions.last().expect("just pushed"))
    }

    /// R90: record `action` unless an identical action is already
    /// journaled. Netfilter rules now outlive daemon restarts, so every
    /// start re-asserts the same install; plain `record` would grow the
    /// journal by one duplicate per restart. Returns `true` when a new
    /// record was written.
    pub fn record_once(&mut self, action: Action) -> Result<bool> {
        if self.actions.iter().any(|r| r.action == action) {
            return Ok(false);
        }
        self.record(action)?;
        Ok(true)
    }

    /// R90: drop every record matching `pred` WITHOUT rolling it back
    /// (the caller has already removed / superseded the underlying
    /// side-effect itself, e.g. flushed our iptables chain before
    /// re-populating it). Returns how many records were dropped.
    pub fn forget(&mut self, pred: impl Fn(&Action) -> bool) -> Result<usize> {
        let before = self.actions.len();
        self.actions.retain(|r| !pred(&r.action));
        let dropped = before - self.actions.len();
        if dropped > 0 {
            self.flush()?;
        }
        Ok(dropped)
    }

    fn flush(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create state dir {}", parent.display()))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .with_context(|| format!("open tempfile {}", tmp.display()))?;
            let payload = serde_json::to_vec_pretty(self)?;
            f.write_all(&payload)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), self.path.display()))?;
        Ok(())
    }

    /// LIFO-rollback every recorded action. Returns one outcome per
    /// action attempted. Any action whose rollback fails stays in
    /// `self.actions` so the next stop attempt can retry it; successful
    /// rollbacks are removed. Never panics — partial success is normal
    /// in the real world (peer product held a rule, file rotated).
    // reason: the `--purge` primitive (removes Persistent enrollment records
    // too). The daemon's routine shutdown uses `rollback_ephemeral` so
    // identity.json survives restarts (H3); this stays for purge + tests.
    #[allow(dead_code)]
    pub fn rollback_all(&mut self) -> Vec<RollbackOutcome> {
        let mut outcomes = Vec::with_capacity(self.actions.len());
        // Iterate backwards by index so we can decide per-action whether
        // to remove (on success) or leave in place (on failure) without
        // the pop/push-back infinite loop the older version had.
        let mut i = self.actions.len();
        while i > 0 {
            i -= 1;
            let outcome = match self.actions[i].action.rollback() {
                Ok(()) => {
                    let recorded = self.actions.remove(i);
                    RollbackOutcome {
                        token: recorded.token,
                        kind_label: action_kind_label(&recorded.action),
                        ok: true,
                        error: None,
                    }
                }
                Err(e) => {
                    // Keep the failed action in self.actions; the
                    // operator can retry or intervene manually.
                    let recorded = &self.actions[i];
                    RollbackOutcome {
                        token: recorded.token.clone(),
                        kind_label: action_kind_label(&recorded.action),
                        ok: false,
                        error: Some(e.to_string()),
                    }
                }
            };
            // Flush after every step so a mid-rollback crash still
            // leaves the state file consistent with reality.
            let _ = self.flush();
            outcomes.push(outcome);
        }
        outcomes
    }

    /// Roll back only `Ephemeral` records, LIFO. `Persistent`
    /// records (e.g. `DeviceIdentity`, `SystemdUserCreate`) are skipped
    /// and stay in the journal so a later `--purge` (`rollback_all`)
    /// still removes them.
    ///
    /// This is what `agentum-shield netfilter uninstall` calls — that
    /// subcommand fires from `intercept.sh start → cleanup_iptables`
    /// every time the interceptor restarts, and we must not wipe the
    /// device identity on a routine interceptor restart.
    //
    // Called from `main.rs` (binary code path). The lib-side
    // test build doesn't link `main.rs`, so clippy flags it dead;
    // the call site is real.
    #[allow(dead_code)]
    pub fn rollback_ephemeral(&mut self) -> Vec<RollbackOutcome> {
        self.rollback_ephemeral_where(|_| true)
    }

    /// R90: the daemon's routine-shutdown rollback. Like
    /// [`rollback_ephemeral`](Self::rollback_ephemeral) but also KEEPS the
    /// netfilter enforcement records (`NftTable`, `IptablesRule`) — and
    /// therefore the live REDIRECT / QUIC-DROP rules — in place.
    ///
    /// A `systemctl restart`, crash-restart or upgrade must never open a
    /// fail-OPEN window where non-root HTTPS goes direct to the LLM
    /// ungoverned. With the rules kept, :443 is redirected to a not-yet-
    /// listening :7073 and refused (fail-CLOSED) until shield-proxy is back.
    /// Rules are removed only by an explicit operator action:
    /// `agentum-shield netfilter uninstall` / `install-shield.sh --uninstall`.
    #[allow(dead_code)]
    pub fn rollback_ephemeral_keep_netfilter(&mut self) -> Vec<RollbackOutcome> {
        self.rollback_ephemeral_where(|a| !a.is_netfilter())
    }

    /// LIFO rollback of the `Ephemeral` records for which `include`
    /// returns true. Everything else stays journaled untouched.
    fn rollback_ephemeral_where(
        &mut self,
        include: impl Fn(&Action) -> bool,
    ) -> Vec<RollbackOutcome> {
        let mut outcomes = Vec::with_capacity(self.actions.len());
        let mut i = self.actions.len();
        while i > 0 {
            i -= 1;
            if self.actions[i].lifecycle == ActionLifecycle::Persistent {
                // Persistent records are left in place — a later
                // `--purge` (rollback_all) still walks them.
                continue;
            }
            if !include(&self.actions[i].action) {
                continue;
            }
            let outcome = match self.actions[i].action.rollback() {
                Ok(()) => {
                    let recorded = self.actions.remove(i);
                    RollbackOutcome {
                        token: recorded.token,
                        kind_label: action_kind_label(&recorded.action),
                        ok: true,
                        error: None,
                    }
                }
                Err(e) => {
                    let recorded = &self.actions[i];
                    RollbackOutcome {
                        token: recorded.token.clone(),
                        kind_label: action_kind_label(&recorded.action),
                        ok: false,
                        error: Some(e.to_string()),
                    }
                }
            };
            // Flush after every step so a mid-rollback crash still
            // leaves the state file consistent with reality.
            let _ = self.flush();
            outcomes.push(outcome);
        }
        outcomes
    }

    /// Remove the state file after a clean shutdown. Called after
    /// `rollback_all` succeeds for every action.
    pub fn clear(&self) -> Result<()> {
        if self.path.exists() {
            fs::remove_file(&self.path)
                .with_context(|| format!("remove state file {}", self.path.display()))?;
        }
        Ok(())
    }

    // reason: introspection helper used by Linux startup paths.
    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Default for ShieldState {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of rolling back a single action. `error` is populated only when
/// `ok == false`.
#[derive(Debug, Clone)]
pub struct RollbackOutcome {
    pub token: String,
    pub kind_label: &'static str,
    pub ok: bool,
    pub error: Option<String>,
}

fn action_kind_label(a: &Action) -> &'static str {
    match a {
        Action::CaInstall { .. } => "ca_install",
        Action::EnvFileAppend { .. } => "env_file_append",
        Action::IptablesRule { .. } => "iptables_rule",
        Action::BpfAttach { .. } => "bpf_attach",
        Action::CgroupCreate { .. } => "cgroup_create",
        Action::SystemdUnit { .. } => "systemd_unit",
        Action::SystemdUserCreate { .. } => "systemd_user_create",
        Action::NftTable { .. } => "nft_table",
        Action::DeviceIdentity { .. } => "device_identity",
    }
}

impl Action {
    /// R90: is this a netfilter enforcement record (the Tier-2 REDIRECT /
    /// QUIC-DROP rules)? These survive routine daemon restarts — see
    /// [`ShieldState::rollback_ephemeral_keep_netfilter`].
    pub fn is_netfilter(&self) -> bool {
        matches!(self, Action::NftTable { .. } | Action::IptablesRule { .. })
    }

    /// Per-variant rollback. Each branch is expected to be idempotent —
    /// if the action has already been rolled back by some other actor
    /// (e.g. the operator manually ran `update-ca-trust`), re-running
    /// rollback must not fail.
    pub fn rollback(&self) -> Result<()> {
        match self {
            Action::CaInstall { path, distro_tool } => rollback_ca(path, distro_tool),
            Action::EnvFileAppend { path, marker } => rollback_env_file(path, marker),
            Action::IptablesRule { binary, args } => rollback_iptables(binary, args),
            Action::BpfAttach {
                program_name,
                cgroup_path,
            } => {
                // Attach is owned by the gateway process; terminating it
                // removes the attachment. We don't directly detach here
                // — doing so would race with the gateway and could
                // leave its internal maps stale. We log for visibility.
                tracing::info!(
                    program = %program_name,
                    cgroup = %cgroup_path.display(),
                    "BPF attach: rollback is implicit via gateway shutdown"
                );
                Ok(())
            }
            Action::CgroupCreate { path } => rollback_cgroup(path),
            Action::SystemdUnit { path, unit_name } => rollback_systemd_unit(path, unit_name),
            Action::SystemdUserCreate { username } => {
                // Deliberate no-op — see comment on the variant.
                tracing::info!(username, "system user left in place (userdel not auto-run)");
                Ok(())
            }
            Action::NftTable { family, name } => rollback_nft_table(family, name),
            Action::DeviceIdentity {
                device_id,
                identity_path,
                ..
            } => rollback_device_identity(device_id, identity_path),
        }
    }
}

fn rollback_device_identity(device_id: &str, identity_path: &Path) -> Result<()> {
    // identity.json removal is idempotent — if the file already
    // vanished (operator surgery, fresh tmpfs, etc.) treat as success.
    if identity_path.exists() {
        fs::remove_file(identity_path)
            .with_context(|| format!("remove identity file {}", identity_path.display()))?;
        tracing::info!(
            device_id,
            path = %identity_path.display(),
            "identity.json removed — next enroll will receive a fresh device_id"
        );
    } else {
        tracing::debug!(
            device_id,
            path = %identity_path.display(),
            "identity.json already absent — rollback no-op"
        );
    }
    Ok(())
}

fn rollback_nft_table(family: &str, name: &str) -> Result<()> {
    // `nft delete table <family> <name>` removes the table and every
    // chain, rule, and set inside it atomically. Only touches our own
    // namespace — cannot affect any peer table. If the table doesn't
    // exist (already removed by an operator, or install never
    // completed), the command returns ENOENT which we treat as OK.
    let out = std::process::Command::new("nft")
        .args(["delete", "table", family, name])
        .output()
        .with_context(|| format!("run nft delete table {family} {name}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("No such file") || stderr.contains("does not exist") {
            tracing::debug!(%stderr, "nft table already absent — rollback no-op");
            return Ok(());
        }
        anyhow::bail!("nft delete table {family} {name} failed: {}", stderr.trim());
    }
    Ok(())
}

fn rollback_ca(path: &Path, distro_tool: &str) -> Result<()> {
    if path.exists() {
        fs::remove_file(path).with_context(|| format!("remove CA cert {}", path.display()))?;
    }
    // Best-effort trust store refresh. Failure here is tolerable — the
    // cert file is gone either way; the tool will pick it up on the
    // next natural invocation.
    let status = std::process::Command::new(distro_tool).output();
    match status {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => {
            tracing::warn!(
                tool = distro_tool,
                stderr = %String::from_utf8_lossy(&o.stderr).trim(),
                "trust-store refresh returned non-zero (cert file was removed; trust state best-effort)"
            );
            Ok(())
        }
        Err(e) => {
            tracing::warn!(tool = distro_tool, error = %e, "could not invoke trust-store refresh");
            Ok(())
        }
    }
}

fn rollback_env_file(path: &Path, marker: &str) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let contents = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let filtered: String = contents
        .lines()
        .filter(|l| !l.contains(marker))
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = filtered;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let tmp = path.with_extension("agentum.tmp");
    {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(out.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn rollback_iptables(binary: &str, args: &[String]) -> Result<()> {
    // Convert the original add/insert into a delete. We accept both
    // `-A` (append) and `-I` (insert) as "add this rule"; `-D` removes
    // a rule that matches exactly.
    let mut delete_args: Vec<String> = Vec::with_capacity(args.len());
    let mut swapped = false;
    for a in args {
        if !swapped && (a == "-A" || a == "-I") {
            delete_args.push("-D".to_string());
            swapped = true;
        } else {
            delete_args.push(a.clone());
        }
    }
    if !swapped {
        anyhow::bail!(
            "recorded iptables args contain neither -A nor -I: {args:?}; cannot derive -D form"
        );
    }
    let out = std::process::Command::new(binary)
        .args(&delete_args)
        .output()
        .with_context(|| format!("run {binary} {delete_args:?}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        // iptables returns 1 when the rule is already gone — treat as OK.
        if stderr.contains("No chain") || stderr.contains("does a matching rule exist") {
            tracing::debug!(%stderr, "iptables rule already removed — treating as success");
            return Ok(());
        }
        anyhow::bail!("{} {:?} failed: {}", binary, delete_args, stderr.trim());
    }
    Ok(())
}

fn rollback_cgroup(path: &Path) -> Result<()> {
    // Only rmdir if empty. If a peer moved processes in (or we didn't
    // get to clear cgroup.procs), refuse — bad rollback that orphans
    // processes would cause service disruption, which the whole point
    // of this module is to prevent.
    let procs = path.join("cgroup.procs");
    if procs.exists() {
        let content = fs::read_to_string(&procs).unwrap_or_default();
        if content.lines().any(|l| !l.trim().is_empty()) {
            anyhow::bail!(
                "cgroup {} still has processes in cgroup.procs — refusing to rmdir",
                path.display()
            );
        }
    }
    if path.exists() {
        fs::remove_dir(path).with_context(|| format!("rmdir cgroup {}", path.display()))?;
    }
    Ok(())
}

fn rollback_systemd_unit(path: &Path, unit_name: &str) -> Result<()> {
    // stop + disable tolerate being called on a unit that's already in
    // the target state; failures on those steps are non-fatal.
    let _ = std::process::Command::new("systemctl")
        .args(["stop", unit_name])
        .output();
    let _ = std::process::Command::new("systemctl")
        .args(["disable", unit_name])
        .output();
    if path.exists() {
        fs::remove_file(path).with_context(|| format!("remove {}", path.display()))?;
    }
    let _ = std::process::Command::new("systemctl")
        .arg("daemon-reload")
        .output();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn tmp_state() -> (TempDir, ShieldState) {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("state.json");
        let state = ShieldState::new_at(path);
        (tmp, state)
    }

    #[test]
    fn empty_state_roundtrips() {
        let (tmp, state) = tmp_state();
        state.flush().unwrap();
        let loaded = ShieldState::load(tmp.path().join("state.json")).unwrap();
        assert_eq!(loaded.schema_version, SCHEMA_VERSION);
        assert!(loaded.actions.is_empty());
    }

    #[test]
    fn record_persists_and_reloads() {
        let (tmp, mut state) = tmp_state();
        let tok = state
            .record(Action::IptablesRule {
                binary: "iptables".into(),
                args: vec!["-t".into(), "nat".into(), "-A".into(), "OUTPUT".into()],
            })
            .unwrap()
            .token
            .clone();
        drop(state);

        let loaded = ShieldState::load(tmp.path().join("state.json")).unwrap();
        assert_eq!(loaded.actions.len(), 1);
        assert_eq!(loaded.actions[0].token, tok);
        match &loaded.actions[0].action {
            Action::IptablesRule { binary, args } => {
                assert_eq!(binary, "iptables");
                assert_eq!(args[2], "-A");
            }
            _ => panic!("wrong action variant"),
        }
    }

    #[test]
    fn record_is_atomic_under_crash() {
        // Simulate: write action 1; open the file mid-read; write action
        // 2 via rename; the reader sees either v1 or v2, never a partial.
        let (tmp, mut state) = tmp_state();
        state
            .record(Action::CgroupCreate {
                path: "/tmp/a".into(),
            })
            .unwrap();
        let snap = fs::read_to_string(tmp.path().join("state.json")).unwrap();
        state
            .record(Action::CgroupCreate {
                path: "/tmp/b".into(),
            })
            .unwrap();
        // The earlier snapshot must be valid JSON.
        let parsed: ShieldState = serde_json::from_str(&snap).unwrap();
        assert_eq!(parsed.actions.len(), 1);
    }

    #[test]
    fn env_file_rollback_removes_marked_lines() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("environment");
        fs::write(
            &p,
            "PATH=/usr/bin\n\
             HTTPS_PROXY=\"http://127.0.0.1:7073\" # agentum-shield\n\
             OTHER_VAR=1\n",
        )
        .unwrap();
        rollback_env_file(&p, "agentum-shield").unwrap();
        let after = fs::read_to_string(&p).unwrap();
        assert!(after.contains("PATH=/usr/bin"));
        assert!(after.contains("OTHER_VAR=1"));
        assert!(!after.contains("agentum-shield"));
    }

    #[test]
    fn rollback_iptables_derives_delete_form() {
        // Can't actually run iptables in tests — just exercise the
        // argument-transformation path via an injected binary. If the
        // derived args are wrong we get a recognizable error.
        let result = rollback_iptables(
            "/bin/false",
            &[
                "-t".into(),
                "nat".into(),
                "-A".into(),
                "OUTPUT".into(),
                "-p".into(),
                "tcp".into(),
                "--dport".into(),
                "443".into(),
                "-j".into(),
                "REDIRECT".into(),
            ],
        );
        // `/bin/false` returns 1, which is NOT the "already deleted"
        // pattern, so we expect an error — but we specifically want to
        // see the derived `-D` form in the error message.
        let err = result.unwrap_err().to_string();
        assert!(err.contains("-D"), "derived args should contain -D: {err}");
        assert!(
            !err.contains("-A"),
            "derived args should NOT contain -A: {err}"
        );
    }

    #[test]
    fn rollback_iptables_rejects_unswappable_args() {
        let result = rollback_iptables("/bin/false", &["-t".into(), "nat".into(), "OUTPUT".into()]);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("neither -A nor -I"));
    }

    #[test]
    fn cgroup_rollback_refuses_when_procs_nonempty() {
        let tmp = TempDir::new().unwrap();
        let cg = tmp.path().join("cgroup");
        fs::create_dir(&cg).unwrap();
        fs::write(cg.join("cgroup.procs"), "12345\n").unwrap();
        let err = rollback_cgroup(&cg).unwrap_err();
        assert!(err.to_string().contains("cgroup.procs"));
        assert!(cg.exists(), "cgroup must NOT be removed with procs inside");
    }

    #[test]
    fn rollback_all_is_lifo() {
        let (_tmp, mut state) = tmp_state();
        let tok1 = state
            .record(Action::CgroupCreate {
                path: "/nonexistent/a".into(),
            })
            .unwrap()
            .token
            .clone();
        let tok2 = state
            .record(Action::CgroupCreate {
                path: "/nonexistent/b".into(),
            })
            .unwrap()
            .token
            .clone();
        let outcomes = state.rollback_all();
        // Rollback order should be b then a.
        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].token, tok2);
        assert_eq!(outcomes[1].token, tok1);
    }

    #[test]
    fn rollback_keeps_failed_actions() {
        let (tmp, mut state) = tmp_state();
        // Record a cgroup rollback that will fail (nonempty procs).
        let cg = tmp.path().join("cg");
        fs::create_dir(&cg).unwrap();
        fs::write(cg.join("cgroup.procs"), "99999\n").unwrap();
        state
            .record(Action::CgroupCreate { path: cg.clone() })
            .unwrap();
        state
            .record(Action::SystemdUserCreate {
                username: "test".into(),
            })
            .unwrap(); // no-op rollback

        let outcomes = state.rollback_all();
        assert_eq!(outcomes.len(), 2);
        // systemd_user_create rolls back successfully (no-op).
        assert!(outcomes[0].ok);
        // cgroup_create fails because procs is populated.
        assert!(!outcomes[1].ok);
        // The failed action remains in state so a retry can pick it up.
        assert_eq!(state.actions.len(), 1);
        matches!(state.actions[0].action, Action::CgroupCreate { .. });
    }

    #[test]
    fn schema_version_mismatch_is_fatal() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("state.json");
        fs::write(&p, r#"{"schema_version": 999, "started_at": "2026-01-01T00:00:00Z", "pid": 1, "actions": []}"#).unwrap();
        let err = ShieldState::load(&p).unwrap_err();
        assert!(err.to_string().contains("schema v999"));
    }

    #[test]
    fn device_identity_records_as_persistent() {
        let (_tmp, mut state) = tmp_state();
        let r = state
            .record(Action::DeviceIdentity {
                device_id: "dc3853e0-599c-4b9d-815b-6f7114353ccb".into(),
                tenant_id: "tenant-demo".into(),
                identity_path: "/tmp/identity.json".into(),
            })
            .unwrap();
        assert_eq!(r.lifecycle, ActionLifecycle::Persistent);

        // SystemdUserCreate is also Persistent — both are
        // enrollment-time artifacts that must outlive interceptor
        // restarts.
        let r = state
            .record(Action::SystemdUserCreate {
                username: "agentum-shield".into(),
            })
            .unwrap();
        assert_eq!(r.lifecycle, ActionLifecycle::Persistent);

        // Anything else stays Ephemeral.
        let r = state
            .record(Action::CgroupCreate {
                path: "/sys/fs/cgroup/agentum".into(),
            })
            .unwrap();
        assert_eq!(r.lifecycle, ActionLifecycle::Ephemeral);
    }

    #[test]
    fn rollback_ephemeral_preserves_persistent() {
        let tmp = TempDir::new().unwrap();
        let id_path = tmp.path().join("identity.json");
        std::fs::write(&id_path, "{}").unwrap();
        let state_path = tmp.path().join("state.json");
        let mut state = ShieldState::new_at(state_path);

        // Two ephemeral cgroups + one persistent device identity in
        // the middle. After rollback_ephemeral the cgroups should be
        // gone (rollback fails for nonexistent cgroups, but the
        // /nonexistent paths simply return Ok since path.exists() is
        // false) and the identity record must remain in the journal.
        let cg_a = tmp.path().join("cg_a");
        let cg_b = tmp.path().join("cg_b");
        // Don't actually create them; rollback_cgroup is a no-op when
        // the dir doesn't exist.
        state.record(Action::CgroupCreate { path: cg_a }).unwrap();
        let id_token = state
            .record(Action::DeviceIdentity {
                device_id: "dc3853e0".into(),
                tenant_id: "tenant-demo".into(),
                identity_path: id_path.clone(),
            })
            .unwrap()
            .token
            .clone();
        state.record(Action::CgroupCreate { path: cg_b }).unwrap();

        let outcomes = state.rollback_ephemeral();
        // Two ephemeral rollbacks; the persistent record is skipped.
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|o| o.ok));

        // Exactly one record left, and it's the device identity.
        assert_eq!(state.actions.len(), 1);
        assert_eq!(state.actions[0].token, id_token);
        assert_eq!(state.actions[0].lifecycle, ActionLifecycle::Persistent);
        assert!(matches!(
            state.actions[0].action,
            Action::DeviceIdentity { .. }
        ));

        // identity.json must still be on disk — the persistent record
        // is not what removed it; rollback_ephemeral doesn't even
        // call the rollback fn.
        assert!(
            id_path.exists(),
            "identity.json must survive ephemeral rollback"
        );
    }

    #[test]
    fn rollback_all_removes_persistent() {
        let tmp = TempDir::new().unwrap();
        let id_path = tmp.path().join("identity.json");
        std::fs::write(&id_path, "{}").unwrap();
        let state_path = tmp.path().join("state.json");
        let mut state = ShieldState::new_at(state_path);

        state
            .record(Action::DeviceIdentity {
                device_id: "dc3853e0".into(),
                tenant_id: "tenant-demo".into(),
                identity_path: id_path.clone(),
            })
            .unwrap();

        let outcomes = state.rollback_all();
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].ok);
        assert!(state.actions.is_empty());
        assert!(
            !id_path.exists(),
            "rollback_all (purge) must delete identity.json"
        );
    }

    #[test]
    fn legacy_state_file_deserializes_as_ephemeral() {
        // Legacy state files have no `lifecycle` field.
        // `#[serde(default)]` on the field must give us Ephemeral.
        let raw = r#"{
            "schema_version": 1,
            "started_at": "2026-05-12T00:00:00Z",
            "pid": 1,
            "actions": [
                {
                    "token": "tok-1",
                    "ts": "2026-05-12T00:00:01Z",
                    "kind": "iptables_rule",
                    "binary": "iptables",
                    "args": ["-t", "nat", "-A", "OUTPUT"]
                },
                {
                    "token": "tok-2",
                    "ts": "2026-05-12T00:00:02Z",
                    "kind": "device_identity",
                    "device_id": "dc3853e0",
                    "tenant_id": "tenant-demo",
                    "identity_path": "/tmp/identity.json"
                }
            ]
        }"#;
        let parsed: ShieldState = serde_json::from_str(raw).expect("legacy file must parse");
        assert_eq!(parsed.actions.len(), 2);
        // Both legacy records lack `lifecycle` on disk → default to
        // Ephemeral. This is intentional: rollback_ephemeral keeps
        // legacy behavior for legacy entries; only newer writes
        // pick up the Persistent lane for DeviceIdentity/SystemdUserCreate.
        for a in &parsed.actions {
            assert_eq!(a.lifecycle, ActionLifecycle::Ephemeral, "token {}", a.token);
        }
    }

    // ── R90: netfilter rules survive routine restarts ──────────────────

    #[test]
    fn keep_netfilter_rollback_skips_nft_and_iptables_records() {
        let (tmp, mut state) = tmp_state();
        let cg = tmp.path().join("cg_never_created");
        state
            .record(Action::NftTable {
                family: "inet".into(),
                name: "agentum_shield".into(),
            })
            .unwrap();
        state
            .record(Action::IptablesRule {
                binary: "iptables".into(),
                args: vec![
                    "-A".into(),
                    "OUTPUT".into(),
                    "-j".into(),
                    "AGENTUM_SHIELD".into(),
                ],
            })
            .unwrap();
        state.record(Action::CgroupCreate { path: cg }).unwrap();

        // Only the cgroup is rolled back — no nft / iptables binary is
        // ever invoked for the kept records.
        let outcomes = state.rollback_ephemeral_keep_netfilter();
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
        assert_eq!(outcomes[0].kind_label, "cgroup_create");
        assert!(outcomes[0].ok);

        assert_eq!(state.actions.len(), 2);
        assert!(state.actions.iter().all(|r| r.action.is_netfilter()));

        // And it is durable: a reload (the next daemon start / an explicit
        // `netfilter uninstall`) still sees both enforcement records.
        let reloaded = ShieldState::load(state.path()).unwrap();
        assert_eq!(reloaded.actions.len(), 2);
    }

    #[test]
    fn is_netfilter_classifies_only_enforcement_records() {
        assert!(Action::NftTable {
            family: "inet".into(),
            name: "agentum_shield".into()
        }
        .is_netfilter());
        assert!(Action::IptablesRule {
            binary: "iptables".into(),
            args: vec![]
        }
        .is_netfilter());
        assert!(!Action::CgroupCreate {
            path: PathBuf::from("/x")
        }
        .is_netfilter());
        assert!(!Action::CaInstall {
            path: PathBuf::from("/x"),
            distro_tool: "update-ca-certificates".into()
        }
        .is_netfilter());
    }

    #[test]
    fn record_once_does_not_duplicate_across_restarts() {
        let (_tmp, mut state) = tmp_state();
        let nft = Action::NftTable {
            family: "inet".into(),
            name: "agentum_shield".into(),
        };
        assert!(state.record_once(nft.clone()).unwrap());
        // Second start re-asserts the same install.
        let mut reloaded = ShieldState::load(state.path()).unwrap();
        assert!(!reloaded.record_once(nft.clone()).unwrap());
        assert_eq!(reloaded.actions.len(), 1);
        let again = ShieldState::load(state.path()).unwrap();
        assert_eq!(again.actions.len(), 1);
    }

    #[test]
    fn forget_drops_without_rollback_and_persists() {
        let (_tmp, mut state) = tmp_state();
        state
            .record(Action::IptablesRule {
                binary: "iptables".into(),
                args: vec!["-A".into(), "AGENTUM_SHIELD".into()],
            })
            .unwrap();
        state
            .record(Action::NftTable {
                family: "inet".into(),
                name: "agentum_shield".into(),
            })
            .unwrap();
        let n = state
            .forget(|a| matches!(a, Action::IptablesRule { .. }))
            .unwrap();
        assert_eq!(n, 1);
        let reloaded = ShieldState::load(state.path()).unwrap();
        assert_eq!(reloaded.actions.len(), 1);
        assert!(matches!(
            reloaded.actions[0].action,
            Action::NftTable { .. }
        ));
    }
}
