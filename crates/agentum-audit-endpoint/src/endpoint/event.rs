use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One audit record emitted from a producer call site on the endpoint.
///
/// Shape is deliberately flat + fixed-size-ish for the hot path; rich payloads
/// (prompt/response bodies) are referenced by `body_hash` and streamed only
/// when a policy flagged them for retention.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub ts_unix_ns: u64,
    pub tenant_id: String,
    pub device_id: String,
    pub session_id: Option<String>,
    pub agent_id: Option<String>,
    pub kind: EventKind,
    /// R42 — endpoint identity tuple, populated by shield's uprobe path so
    /// central can resolve the (device, exec_path, exec_hash,
    /// parent_launcher) tuple to a real `agent_id` instead of the legacy
    /// nil-UUID sentinel. `None` from producers that already carry a real
    /// `agent_id` (shield-proxy env-injected path), from older shields
    /// pre-R42, or when `/proc/<pid>/exe` was unreadable. The wire skips
    /// the field when `None` so the segment stays compact for the
    /// majority case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_path: Option<String>,
    /// R42 — blake3 hex of the originating binary's bytes. Content-addressed
    /// identity component: version bumps create a new agent on first
    /// sight. `None` when shield couldn't read the file (permission, file
    /// gone). See §2 of the R42 design.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_hash: Option<String>,
    /// R42 — C-narrow launcher walker result. Distinguishes `node running
    /// claude` from `node running codex` even when the runtime binary is
    /// identical. Falls back to the immediate parent's `comm` when no
    /// known launcher is found up to depth 8; `None` when shield could
    /// not walk `/proc/<pid>/status` at all. See §2.2 + §2.3 of the
    /// R42 design.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_launcher: Option<String>,
    /// R42 — full forensic ancestry chain (root → leaf, up to depth 8).
    /// Separate from the identity tuple: this is what the firing-detail
    /// page renders as a breadcrumb (`systemd › sshd › zsh › claude ›
    /// node`). Empty for old shields and for producers that don't walk
    /// `/proc` (shield-proxy). See §2.4 of the R42 design.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_lineage: Vec<ProcessAncestor>,
}

/// R42 — one rung on the forensic ancestry chain carried by
/// [`AuditEvent::process_lineage`]. PIDs are recorded for trace-back even
/// though they get reused; `comm` and `exec_path` are the
/// human-readable fields. `exec_path` is best-effort and may be empty on
/// EACCES (e.g. when shield walks past a process owned by another user).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessAncestor {
    pub pid: u32,
    pub comm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exec_path: String,
}

/// Attribution for a tool-call [`EventKind::DecisionEmitted`].
///
/// `Default` exists so producers and tests can build a detail with
/// `..Default::default()` and stay source-compatible when fields are added
/// (every addition so far is serde-additive: omitted when empty, defaulted
/// when absent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDecisionDetail {
    pub tool_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_call_id: String,
    /// Deny reason (`"cedar_deny"`, `"declared_tools"`, `"arg_blocklist:…"`, …).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// TLS SNI / upstream host the tool call was returned by.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    /// Observe-posture would-have-denied flag (the call was allowed).
    #[serde(default)]
    pub would_block: bool,
    #[serde(default)]
    pub streaming: bool,
    /// Task B (2026-10-07): shell tool calls only — EVERY evaluated Cedar
    /// action (not just the first deny), the base `tool:<shell>` first, then
    /// each `tool:<shell>:<bin>[:<verb>]` in first-occurrence order. Present
    /// on allowed calls too. Empty (omitted) for non-shell tools.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_actions: Vec<ShellSubActionRecord>,
    /// Task B: the shell command, DLP-redacted (secrets replaced by
    /// `[REDACTED:<kind>]`) and length-capped by the producer. NEVER the raw
    /// command. `None` for non-shell tools / no extractable command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_redacted: Option<String>,
    /// Task B: why the shell command could not be analyzed (⇒ denied without
    /// consulting Cedar for its commands). `None` when it parsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unanalyzable_reason: Option<String>,
    /// R01 §4: the endpoint governance posture the decision was made under
    /// (`"observe"` | `"enforce"`). `None` from producers with no posture
    /// concept (cloud gateway) and from events written before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub posture: Option<String>,
    /// R01 §4: under `posture = "observe"`, the first deny reason the call
    /// WOULD have received (the call was allowed, `would_block = true`).
    /// Credential-free: it is a policy / rule description, never argument
    /// content. `None` when nothing would have been denied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_deny_reason: Option<String>,
    /// R01 §5: non-shell tool calls — the call's arguments JSON,
    /// credential-masked and DLP-redacted, capped at 4 KiB by the producer.
    /// NEVER the raw arguments. `None` for shell tools (they carry
    /// `command_redacted`) and for producers that do not capture arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_redacted: Option<String>,
    /// R01 §5: a Gate-3 `Warn`-severity argument rule matched this (allowed)
    /// call — the matched rule's pattern. Previously metrics-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_rule_warn: Option<String>,
    /// R01 §5: non-shell tool calls — the `files` / `net` facets of the
    /// call's Cedar context (`{"files": {...}, "net": {...}}`), credential-
    /// masked and DLP-redacted, capped at 4 KiB by the producer. `None` for
    /// shell tools (their facts are per sub-action) and for producers without
    /// facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<serde_json::Value>,
    /// R01 §3.2 / §5: shell tool calls — the reason codes (fixed vocabulary,
    /// e.g. `dynamic_command_name`, `syntax_error`) why part of the command
    /// could not be analysed; they are the `context.reasons` of the
    /// `tool:<shell>:@unanalyzable` sub-action. Empty (omitted) when the
    /// whole command was analysed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unanalyzable_reasons: Vec<String>,
}

/// Task B: one evaluated Cedar action of a shell tool call.
///
/// R01 §5 added the v2 visibility fields; every one is serde-additive
/// (omitted when empty, defaulted when absent), so old rows parse and the
/// central ClickHouse queries over `action` / `decision` / `forbid` keep
/// working.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellSubActionRecord {
    /// `tool:<shell>`, `tool:<shell>:<bin>[:<verb>]`, `tool:<shell>:aws:<svc>:<op>`,
    /// remote `tool:<shell>:@ssm:…` forms, or `tool:<shell>:@unanalyzable`.
    pub action: String,
    /// `allow` / `deny` (never `transform`).
    pub decision: Decision,
    /// `true` iff denied AND the deny is not a plain default deny: an
    /// explicit Cedar `forbid`, a structural PDP deny (suspended, no policy,
    /// …) or a catalog hard-floor command. `false` on allow and on a plain
    /// default deny (no permit matched).
    #[serde(default)]
    pub forbid: bool,
    /// R01: request kind, `base` | `exec` | `unanalyzable`. Empty on events
    /// written before R01.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// R01: execution origin (`top`, `cmdsubst`, `function`, `loop`, …);
    /// empty for the base / unanalyzable requests.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    /// R01: wrapper / executor chain, outermost first (`["sudo"]`,
    /// `["sh -c"]`, `["ssm"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    /// R01: remote via chain (`ssm`, `ssh`, `ssm:ssh`, `kexec`, `container`);
    /// empty when the program runs locally.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_via: String,
    /// R01 §5: the Cedar context this sub-action was evaluated with, as its
    /// audit projection (no `command` / `segment`), credential-masked and
    /// DLP-redacted, capped at 4 KiB per item and 32 KiB per event by the
    /// producer (an over-cap projection is replaced by a `{"truncated": …}`
    /// marker object).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<serde_json::Value>,
    /// R01 §5: the source text of this simple command, DLP-redacted and
    /// capped at 512 bytes. NEVER the raw segment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment_redacted: Option<String>,
}

impl Default for ShellSubActionRecord {
    /// Fail-closed default (`decision = deny`) so a record built with
    /// `..Default::default()` never reads as an allow by accident.
    fn default() -> Self {
        Self {
            action: String::new(),
            decision: Decision::Deny,
            forbid: false,
            kind: String::new(),
            origin: String::new(),
            via: Vec::new(),
            remote_via: String::new(),
            facts: None,
            segment_redacted: None,
        }
    }
}

// `DecisionEmitted` carries the tool-decision detail inline (R01 grew it by
// the v2 `facts` / `unanalyzable_reasons` fields). Events are short-lived
// wire records serialised once per decision; boxing the detail would break
// every producer's struct literal for no measurable gain.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    RequestReceived {
        method: String,
        host: String,
        model: Option<String>,
        body_hash: [u8; 32],
    },
    DecisionEmitted {
        decision: Decision,
        matched_policy_ids: Vec<String>,
        gate1_ok: bool,
        gate2_ok: bool,
        gate3_ok: bool,
        eval_duration_ns: u64,
        /// Tool-call decisions only: WHICH tool was allowed/denied and why.
        /// Without it a blocked `Bash` is indistinguishable from an allowed
        /// `Read` in `endpoint_audit_events`. Additive on the JSON-lines
        /// wire: omitted when `None`, defaulted when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<ToolDecisionDetail>,
    },
    ArgRedaction {
        tool_name: String,
        tool_call_id: String,
        rule_id: String,
        arg_hash: [u8; 32],
    },
    ShieldState {
        tier: String,
        attached: bool,
        detail: Option<String>,
    },
    KernelEvent {
        cgroup_id: u64,
        pid: u32,
        dest_ip: String,
        dest_port: u16,
        blocked: bool,
    },
    AuditGap {
        lost_count: u64,
    },
    /// A connection was allowed to pass through the Shield proxy without
    /// TLS termination. Carries destination-level context only — the
    /// request/response bodies are not visible at this layer. Emitted
    /// when `InspectionMode::Passthrough` fired for the connection's SNI.
    TlsPassthroughAllowed {
        sni: String,
        upstream_ip: String,
        upstream_port: u16,
        cgroup_id: Option<u64>,
        reason: String,
    },
    /// A connection was denied (TCP RST) because the destination is not
    /// allowed for this device. Destination-level enforcement; no body
    /// inspection was attempted.
    TlsPassthroughDenied {
        sni: String,
        upstream_ip: String,
        upstream_port: u16,
        cgroup_id: Option<u64>,
        reason: String,
    },
    /// An outbound LLM-bound flow was observed from an endpoint process
    /// that Shield **cannot inspect today** — no MITM is in place for
    /// the destination SNI and no uprobe is attached to the process's
    /// TLS library. Emitted by the cgroup/connect4 hook so operators
    /// can see the uncovered inventory before shipping uprobe coverage
    /// (P.2a / P.2b) or expanding the MITM SNI set.
    ///
    /// Zero plaintext ever rides this event. The fields are strictly
    /// destination-level metadata the kernel + userspace classifier can
    /// see without touching the TLS session:
    ///
    ///   * `sni` — best-effort from the TLS ClientHello when the proxy
    ///     path saw one; `None` when the kernel hook fires before any
    ///     TLS bytes are observed.
    ///   * `dest_ip`/`dest_port` — resolved peer address from
    ///     `connect(2)`.
    ///   * `pid`/`exe_path` — the endpoint process and its `/proc/<pid>/exe`
    ///     resolved path, so operators can identify the agent binary.
    ///   * `cgroup_id` — from the existing cgroup/connect4 hook when
    ///     available; `None` on non-Linux.
    ///   * `tls_library_detected` — `"openssl"`, `"rustls"`, `"boringssl"`,
    ///     `"gnutls"`, `"nss"`, or `"unknown"` — best-effort fingerprint
    ///     from `/proc/<pid>/maps`. Approximate by design; the classifier
    ///     only needs to distinguish "uprobe-ready" libraries from
    ///     unknowns.
    ///   * `reason` — why Shield classified this flow as uncovered,
    ///     e.g. `"no_mitm_no_uprobe"`, `"bundled_rustls_no_uprobe"`,
    ///     `"unknown_tls_library"`.
    ///
    /// Shape intentionally mirrors [`Self::TlsPassthroughAllowed`] and
    /// [`Self::TlsPassthroughDenied`] so dashboards that group on
    /// destination-level events handle the new variant with minimal
    /// new code.
    UninterceptedFlow {
        sni: Option<String>,
        dest_ip: String,
        dest_port: u16,
        pid: u32,
        exe_path: String,
        cgroup_id: Option<u64>,
        tls_library_detected: Option<String>,
        reason: String,
    },
    /// An LLM response asked the agent to call a tool. Observational
    /// only — Gate-3 `ArgRedaction` is the enforcement variant; this
    /// one fires regardless of block/allow so dashboards can plot
    /// every tool-call request. Payload is hashed (blake3) so audit
    /// events don't carry raw arguments on the wire.
    ToolCallObserved {
        /// OpenAI function_call id or Anthropic tool_use id — stable
        /// across the request→result pair; use it to join the two
        /// events for per-call timelines.
        tool_call_id: String,
        /// Tool name as the model requested it (`bash`, `shell`,
        /// `read_file`, etc.). Not normalized — dashboards keep the
        /// string raw so operators can see spelling variations across
        /// providers.
        tool_name: String,
        /// blake3 of the raw `arguments` JSON string (OpenAI) or the
        /// `input` object serialized canonically (Anthropic).
        arguments_hash: [u8; 32],
        /// Argument byte length — lets operators gauge payload size
        /// without seeing the payload.
        arguments_size_bytes: u32,
        /// Which LLM-provider schema this came out of: `"openai"`,
        /// `"anthropic"`, etc. Useful for classifying the stream.
        provider: String,
    },
    /// A prompt message (user / system / assistant text) carried at
    /// least one D.1 DLP finding at or above the operator-configured
    /// severity threshold. Sibling of `ToolResultObserved` on the
    /// request-side DLP surface: `ToolResultObserved` covers tool
    /// outputs flowing back to the model; this variant covers the
    /// human-authored + system-authored text flowing toward the model.
    ///
    /// Payload is hashed (blake3) + reduced to per-kind counts; no
    /// plaintext ever rides this wire. See sprint D.3.
    PromptDlpFinding {
        /// Canonical role: `"user"`, `"system"`, `"assistant"`, or
        /// the provider-reported literal when it's something else
        /// (e.g. OpenAI `"developer"`).
        role: String,
        /// Index into the request's `messages[]` array. Stable per
        /// request so dashboards can join a finding back to the
        /// originating message.
        message_index: u32,
        /// blake3 of the extracted text the scan was run against.
        /// **Never** the plaintext — operators correlate across events
        /// by equal hash, not by substring.
        content_hash: [u8; 32],
        /// How many findings the D.1 detector produced on this message.
        finding_count: u32,
        /// Deduplicated + sorted list of PII kinds detected. Bounded
        /// by the detector's kind enum (≤ 16 variants today), so the
        /// vec never grows beyond that.
        pii_kinds: Vec<String>,
        /// Highest severity seen on this message, snake-cased:
        /// `"low"`, `"medium"`, `"high"`, `"critical"`. Dashboards
        /// filter on this to separate "block-worthy" from
        /// "tell-me-later" findings.
        severity: String,
    },
    /// V.2a — one `execve(2)` call observed on the endpoint host.
    /// Emitted once per successful exec transition by the
    /// `sched:sched_process_exec` BPF tracepoint. Universal: fires
    /// for every agent (Codex, Claude Code, curl, npm, shell scripts)
    /// regardless of TLS library, because it hooks at the kernel's
    /// exec layer below any userspace plumbing.
    ///
    /// **Not sensitive by default.** Process argv is already visible
    /// via `ps auxww` to anyone with host access; we ship the raw
    /// bytes here so operators can read what command ran without a
    /// separate join store. Deployments that treat argv as a secret
    /// (classified environments where an env-var-style secret lands
    /// on the command line) can set
    /// `AGENTUM_EXEC_AUDIT_HASH_ARGV=1` to opt the userspace
    /// consumer into blake3-hashing `argv` before emit.
    /// The hash-mode path is deferred — today V.2a always ships
    /// raw. See V.2a sprint doc for the tracked follow-up.
    ProcessExec {
        /// Pid of the newly-execed process.
        pid: u32,
        /// Parent pid — the task that called `execve`. Filled by
        /// userspace from `/proc/<pid>/status PPid:` on event
        /// receipt. Zero if the parent vanished before userspace
        /// looked.
        ppid: u32,
        /// Real uid / gid at the time of exec.
        uid: u32,
        gid: u32,
        /// Kernel cgroup id from `bpf_get_current_cgroup_id()`.
        /// Operators correlate against the governed-cgroup map
        /// populated by Shield's systemd unit.
        cgroup_id: u64,
        /// Resolved exe path — the kernel's `bprm->filename`. Raw
        /// bytes lossy-decoded to UTF-8 by the userspace consumer.
        /// Empty string if the tracepoint's `__data_loc` read
        /// failed (rare; recorded so operators can triage).
        exe_path: String,
        /// NUL-separated flattened argv, same layout as
        /// `/proc/<pid>/cmdline`. Populated by the userspace
        /// consumer post-event since portable in-BPF access to
        /// `current->mm->arg_start..arg_end` requires CO-RE.
        /// Empty string when `/proc/<pid>/cmdline` was not
        /// readable (process exited before userspace raced it).
        argv: String,
        /// Bytes captured in `argv` (≤ MAX_ARGV_BYTES = 1024).
        /// Split out from `argv.len()` so downstream doesn't need
        /// to assume that contract.
        argv_len: u32,
        /// `true` if the raw `/proc/<pid>/cmdline` was longer than
        /// MAX_ARGV_BYTES and the tail was cut. Dashboards filter
        /// on this to surface over-long command lines.
        argv_truncated: bool,
        /// Nanosecond timestamp captured by the BPF tracepoint
        /// via `bpf_ktime_get_ns()` (CLOCK_MONOTONIC at boot +
        /// boot offset since kernel 5.10); translated to UNIX
        /// epoch-ns by the userspace consumer.
        ts_unix_ns: u64,
    },
    /// V.2b — the matching side of [`EventKind::ProcessExec`] for
    /// processes that tripped an operator-configured rule and were
    /// (attempted to be) killed via `kill(pid, SIGKILL)`. Emitted in
    /// addition to the base `ProcessExec` event so dashboards that
    /// bucket on `type` can filter `process_exec_blocked` without
    /// walking an optional field on every `process_exec` record.
    ///
    /// **Both modes emit this event.** Under `GatewayMode::Observe`
    /// the signal is advisory (no kill syscall fires); under
    /// `GatewayMode::Enforce` the signal coincides with the
    /// `kill(2)`. Operators running in Observe see exactly which
    /// processes *would* have been killed, which mirrors M.2's
    /// observe-then-enforce discipline.
    ///
    /// The reason string is stable across the wire: `reason` carries
    /// the matched exe pattern + optional alert label so dashboards
    /// can count blocks per rule, and `argv_pattern` surfaces the
    /// argv regex that fired (or `None` when the rule was
    /// exe-only).
    ProcessExecBlocked {
        /// Pid of the process that matched the rule. Same pid as
        /// the paired [`Self::ProcessExec`] event (join key).
        pid: u32,
        /// Glob pattern from the triggering rule (e.g. `*/bash`).
        exe_pattern: String,
        /// Argv regex from the triggering rule — `None` when the
        /// rule was exe-only.
        argv_pattern: Option<String>,
        /// Operator-authored label from the rule file's
        /// `alert_label:` field, if any. Dashboards group on this
        /// to turn a rule-ID into a human-readable category.
        alert_label: Option<String>,
        /// `true` when the rule was `block_and_alert` severity —
        /// mirrors the same flag on `ArgRedaction`.
        alert: bool,
        /// `true` when the gateway was in `Enforce` mode and the
        /// `kill(2)` system call was actually invoked. `false` when
        /// the gateway was in `Observe` mode (audit-only).
        killed: bool,
        /// Raw errno surfaced from `kill(2)` when enforcement ran.
        /// `0` on success, or the libc errno number on failure
        /// (`ESRCH = 3`: process already exited; `EPERM = 1`:
        /// daemon lost CAP_KILL). `None` under Observe mode where
        /// no kill was attempted.
        kill_errno: Option<i32>,
    },
    /// A tool's output was sent back to the LLM as context for the
    /// next turn. Most enterprise-sensitive surface in AI-agent flows
    /// (file contents, shell output, DB rows) — this event is the
    /// primary hook for downstream DLP scanners.
    ToolResultObserved {
        /// The ID from the matching `ToolCallObserved`.
        tool_call_id: String,
        /// blake3 of the full result content.
        result_hash: [u8; 32],
        /// Size in bytes of the result body (decoded). Auditors use
        /// this to detect exfiltration patterns: a benign tool call
        /// that returns unusually large results is worth a look.
        result_size_bytes: u64,
        /// Whether the tool reported an error (OpenAI marks errors
        /// with role="tool" + is_error; Anthropic marks
        /// tool_result.is_error=true).
        is_error: bool,
        /// How many PII findings the D.1 classifier produced on the
        /// result content. Zero = clean; N > 0 = the tool returned
        /// N sensitive values to the model.
        pii_findings: u32,
        /// Per-kind counts for the top PII categories seen. Kept
        /// small to keep audit events compact (≤ 10 entries).
        pii_kinds: Vec<String>,
        /// Provider schema, same as ToolCallObserved.
        provider: String,
    },
    /// R06 — DLP-redacted prompt body captured on the endpoint MITM
    /// plane. Sibling of [`Self::PromptDlpFinding`], which carries
    /// only `(content_hash, finding_count, kinds, severity)`. Where
    /// `PromptDlpFinding` answers "*was* PII present?", this variant
    /// answers "*what did the agent send?*" — operator visibility is
    /// the explicit goal.
    ///
    /// **Body content is always DLP-redacted in R06** regardless of
    /// `retention`. The variant exists to land an operator-readable
    /// view of every observed prompt; raw retention awaits R06b once
    /// segment encryption (R07) ships. See `RedactedMessage::content`
    /// and [`PromptRetention`] for the per-mode contract.
    ///
    /// **Per-message 8 KB cap.** Each `RedactedMessage::content` is
    /// hard-capped at 8 KiB with a trailing `…(truncated N KB)` marker
    /// so a single oversized prompt cannot blow the segment budget.
    /// `original_size_bytes` records the pre-cap byte length and
    /// `truncated` flips when the cap fired.
    PromptCaptured {
        /// One entry per observed `messages[]` element. Messages with
        /// no user-visible text (pure tool_use turns, image-only
        /// turns) are skipped — `extract_prompt_messages` would yield
        /// an empty `text`, and capturing an empty redacted body is
        /// not useful.
        messages: Vec<RedactedMessage>,
        /// `body.model` from the LLM request (e.g. `"gpt-4o"`,
        /// `"claude-sonnet-4-20250514"`). `None` when the request
        /// JSON omitted the field, which shouldn't happen for a
        /// well-formed LLM call but is harmless audit-wise.
        model: Option<String>,
        /// Effective retention posture at emit time, after tier
        /// gating + downgrade. `Raw` is recorded as a label even
        /// though R06 still emits redacted content; R06b reuses
        /// the same variant once segment encryption is in place.
        retention: PromptRetention,
        /// R44 — `true` when the upstream transport plaintext stream
        /// hit the per-PID reassembler cap and the buffered prefix
        /// (from which these `messages` were extracted) is shorter
        /// than what flowed on the wire. Dashboards filter on this
        /// to surface "the request was much larger than what we
        /// captured" without losing the messages we *did* extract.
        ///
        /// `#[serde(default)]` so older central instances that
        /// shipped before R44 land deserialize new endpoint events
        /// cleanly (missing field → `false`, which is the pre-R44
        /// semantic).
        #[serde(default)]
        transport_truncated: bool,
    },
    /// R42 Phase 5 — emitted by central ingest the first time it sees an
    /// endpoint-plane identity tuple `(device_id, exec_path, exec_hash,
    /// parent_launcher)` and materializes a new `agents` row for it.
    ///
    /// `quarantined` mirrors the per-tier knob from §3.4 of the R42
    /// design — `true` on high-trust tiers (Enterprise) so the operator
    /// sees an alert; `false` on low-trust tiers so the discovery just
    /// surfaces in the audit timeline. Severity is decided centrally
    /// from the `quarantined` flag, not on the wire.
    ///
    /// Producers (i.e. central) MUST emit this only when the
    /// `find_or_create_agent` call actually inserted a row (the
    /// `(xmax = 0) AS created` Postgres trick). Repeated sightings of
    /// an already-known agent do NOT re-emit.
    EndpointAgentFirstSight {
        /// Same as `AuditEvent.device_id` — included in the payload so
        /// dashboards rendering the kind-typed payload don't need to
        /// join back to the envelope.
        device_id: String,
        /// Resolved binary path (`/proc/<pid>/exe`) at first sight.
        exec_path: String,
        /// blake3 hex of the binary bytes — content-addressed identity.
        exec_hash: String,
        /// C-narrow launcher walk result, or fallback to immediate
        /// parent `comm`. Empty string when shield couldn't walk `/proc`.
        parent_launcher: String,
        /// Tenant tier label (`free`, `pro`, `enterprise`, `unknown`)
        /// at the time of discovery — drives the `quarantined` decision.
        tier: String,
        /// `true` when the new agent row was created with
        /// `quarantine_status = 'quarantined'` (Enterprise default per
        /// §3.4); `false` when it was created `active`.
        quarantined: bool,
    },
    /// R42 Phase 5 — emitted by central ingest when an event arrived
    /// without `agent_id` AND was missing the `exec_hash` half of the
    /// identity tuple. The event is still persisted but the `agent_id`
    /// column is left as the nil-UUID sentinel (the legacy "unresolved"
    /// shape) — operators can pivot off this event kind to triage what
    /// agents are still shipping without a hash (older shields, or
    /// `/proc/<pid>/exe` unreadable).
    EndpointIdentityUnresolved {
        /// Same as `AuditEvent.device_id` — included in the payload so
        /// dashboards rendering the kind-typed payload don't need to
        /// join back to the envelope.
        device_id: String,
        /// Whatever shield did manage to resolve, for triage.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exec_path: Option<String>,
        /// Whatever shield did manage to resolve, for triage.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_launcher: Option<String>,
    },
    /// Forward-compatibility catch-all. A central instance running an
    /// older `agentum-audit` schema MUST NOT reject an entire shipped
    /// segment when a newer endpoint emits an unknown variant — that
    /// would lose every event in the segment, not just the unknown
    /// one. With `#[serde(other)]`, an unrecognized `type` tag falls
    /// into this variant on read so the rest of the segment still
    /// deserializes.
    ///
    /// Producers MUST NOT emit `Unknown` directly — it carries no
    /// payload by design (any payload would be lost on the older
    /// reader anyway). Consumers seeing `Unknown` should emit a
    /// "skipped unrecognized event" metric and move on.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Deny,
    Transform,
}

/// R06 — one redacted message inside a [`EventKind::PromptCaptured`]
/// event. The shape mirrors the `messages[]` array in an OpenAI /
/// Anthropic request body, with two extra fields: `original_size_bytes`
/// (for size-distribution analytics without storing the original
/// bytes) and `truncated` (for filtering on dashboards).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedactedMessage {
    /// Canonical role: `"user"`, `"system"`, `"assistant"`,
    /// `"developer"` (OpenAI), or whatever the provider literal was
    /// when it didn't match. Stable per request so dashboards can
    /// join back to the originating array index.
    pub role: String,
    /// 0-based index into `body.messages[]`. Stable per request so
    /// findings + captures correlate.
    pub message_index: u32,
    /// The user-visible text after DLP redaction + 8 KB truncation.
    /// Every detected PII span has been replaced inline with
    /// `[REDACTED:<kind>]` (snake-case kind name from the DLP
    /// taxonomy: `email`, `credit_card`, `aws_access_key_id`, …).
    /// When the pre-cap byte length exceeded 8 KiB, a trailing
    /// marker `…(truncated N KB)` is appended.
    pub content: String,
    /// Pre-cap byte length of the extracted message text. Lets
    /// auditors gauge prompt size without storing the original
    /// bytes when truncation fired.
    pub original_size_bytes: u32,
    /// `true` when the 8 KB cap fired and the trailing
    /// `…(truncated N KB)` marker was appended.
    pub truncated: bool,
    /// Deduplicated, sorted snake-case PII kinds detected in this
    /// message. Empty when DLP found nothing; non-empty `pii_kinds`
    /// imply the `content` field has at least one `[REDACTED:…]`
    /// marker.
    pub pii_kinds: Vec<String>,
}

/// R06 — operator-visible retention label on a [`EventKind::PromptCaptured`]
/// event. Mirrors `agentum_core::tier_limits::PromptCaptureMode` but
/// lives in `agentum-audit` because endpoint segments are written
/// by crates that don't (and shouldn't) depend on `agentum-core`'s
/// config surface.
///
/// **R06 contract:** `Redacted` and `Raw` both ship redacted
/// content. The label exists so operators who opt into raw on an
/// enterprise tier see `retention = raw` on the segment even before
/// R07's encryption-at-rest ships the actual unredacted body. R06b
/// will reuse the same variant + label once raw retention
/// materializes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptRetention {
    /// Capture suppressed at the proxy. Emitted only when the
    /// caller forces an explicit `None` retention on the wire to
    /// distinguish "no event because nothing happened" from "no
    /// event because operator opted out". (Today the proxy simply
    /// skips emission on `None`; this variant is reserved for
    /// future use.)
    None,
    /// Default. Content carries `[REDACTED:<kind>]` tokens for every
    /// detected PII span and is hard-capped at 8 KB per message.
    Redacted,
    /// Operator opted into raw retention on an enterprise tier.
    /// **R06 still emits redacted content** — the tag is
    /// forward-compatible with R06b, which materializes the
    /// unredacted body once R07's segment encryption is in place.
    Raw,
}

impl AuditEvent {
    pub fn new(
        tenant_id: impl Into<String>,
        device_id: impl Into<String>,
        kind: EventKind,
    ) -> Self {
        let ts_unix_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Self {
            event_id: Uuid::new_v4(),
            ts_unix_ns,
            tenant_id: tenant_id.into(),
            device_id: device_id.into(),
            session_id: None,
            agent_id: None,
            kind,
            exec_path: None,
            exec_hash: None,
            parent_launcher: None,
            process_lineage: Vec::new(),
        }
    }

    pub fn with_session(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    pub fn with_agent(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }

    /// R42 — attach the endpoint-resolved process-identity tuple
    /// (`exec_path`, `exec_hash`, `parent_launcher`, `process_lineage`)
    /// onto the event in one builder call. Callers on the shield side
    /// own a `shield::identity::Resolver` and convert
    /// `Resolver::resolve(pid)` into this set of fields; rather than
    /// taking a typed `ProcessIdentity` (which lives in `agentum-shield`
    /// and would invert the crate dependency) the builder accepts the
    /// fields directly. Empty inputs are stored as-is so the existing
    /// `skip_serializing_if` predicates keep their effect on the wire.
    pub fn with_endpoint_identity(
        mut self,
        exec_path: Option<String>,
        exec_hash: Option<String>,
        parent_launcher: Option<String>,
        process_lineage: Vec<ProcessAncestor>,
    ) -> Self {
        self.exec_path = exec_path;
        self.exec_hash = exec_hash;
        self.parent_launcher = parent_launcher;
        self.process_lineage = process_lineage;
        self
    }
}

pub type SharedEvent = Arc<AuditEvent>;

/// Canonical hash for audit payloads (blake3). Producers hash argument
/// blobs, request bodies, etc. through this helper so wire format stays
/// consistent and callers don't need a blake3 dep of their own.
pub fn hash_payload(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Task B: a shell DecisionEmitted carries every evaluated sub-action
    /// plus the DLP-redacted command, and round-trips through JSON.
    #[test]
    fn decision_detail_shell_sub_actions_roundtrip() {
        let detail = ToolDecisionDetail {
            tool_name: "bash".into(),
            tool_call_id: "toolu_1".into(),
            reason: String::new(),
            host: "api.anthropic.com".into(),
            provider: "anthropic".into(),
            would_block: false,
            streaming: true,
            sub_actions: vec![
                ShellSubActionRecord {
                    action: "tool:bash".into(),
                    decision: Decision::Allow,
                    forbid: false,
                    ..Default::default()
                },
                ShellSubActionRecord {
                    action: "tool:bash:curl".into(),
                    decision: Decision::Deny,
                    forbid: true,
                    ..Default::default()
                },
            ],
            command_redacted: Some("curl -H [REDACTED:bearer_token] x".into()),
            unanalyzable_reason: None,
            posture: None,
            would_deny_reason: None,
            args_redacted: None,
            arg_rule_warn: None,
            facts: None,
            unanalyzable_reasons: Vec::new(),
        };
        let ev = AuditEvent::new(
            "t",
            "d",
            EventKind::DecisionEmitted {
                decision: Decision::Deny,
                matched_policy_ids: vec![],
                gate1_ok: false,
                gate2_ok: false,
                gate3_ok: false,
                eval_duration_ns: 0,
                detail: Some(detail.clone()),
            },
        );
        let json = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(
            json["kind"]["detail"]["sub_actions"][1]["action"],
            "tool:bash:curl"
        );
        assert_eq!(json["kind"]["detail"]["sub_actions"][1]["decision"], "deny");
        assert_eq!(json["kind"]["detail"]["sub_actions"][1]["forbid"], true);
        assert_eq!(
            json["kind"]["detail"]["command_redacted"],
            "curl -H [REDACTED:bearer_token] x"
        );
        assert!(json["kind"]["detail"].get("unanalyzable_reason").is_none());
        let back: AuditEvent = serde_json::from_value(json).expect("deserialize");
        match back.kind {
            EventKind::DecisionEmitted {
                detail: Some(d), ..
            } => assert_eq!(d, detail),
            other => panic!("unexpected kind {other:?}"),
        }
    }

    /// R01 §4/§5: the posture / would-deny / args / Gate-3 warn fields
    /// round-trip through JSON.
    #[test]
    fn decision_detail_posture_fields_roundtrip() {
        let detail = ToolDecisionDetail {
            tool_name: "write".into(),
            would_block: true,
            posture: Some("observe".into()),
            would_deny_reason: Some("tool not authorized by policy: tool:write".into()),
            args_redacted: Some(r#"{"path":"/x","token":"[REDACTED:credential]"}"#.into()),
            arg_rule_warn: Some("rm -rf".into()),
            ..Default::default()
        };
        let json = serde_json::to_value(&detail).expect("serialize");
        assert_eq!(json["posture"], "observe");
        assert_eq!(
            json["would_deny_reason"],
            "tool not authorized by policy: tool:write"
        );
        assert_eq!(json["arg_rule_warn"], "rm -rf");
        let back: ToolDecisionDetail = serde_json::from_value(json).expect("deserialize");
        assert_eq!(back, detail);
    }

    /// Task B: events written before the shell fields existed still parse
    /// (serde defaults), and a non-shell detail serializes without them.
    #[test]
    fn decision_detail_without_shell_fields_parses() {
        let old = serde_json::json!({
            "tool_name": "Read",
            "tool_call_id": "toolu_9",
            "would_block": false,
            "streaming": false
        });
        let d: ToolDecisionDetail = serde_json::from_value(old).expect("old shape parses");
        assert!(d.sub_actions.is_empty());
        assert_eq!(d.command_redacted, None);
        assert_eq!(d.unanalyzable_reason, None);
        let json = serde_json::to_value(&d).expect("serialize");
        assert!(json.get("sub_actions").is_none());
        assert!(json.get("command_redacted").is_none());
        // R01: the posture / visibility fields are additive too.
        assert_eq!(d.posture, None);
        assert_eq!(d.would_deny_reason, None);
        assert_eq!(d.args_redacted, None);
        assert_eq!(d.arg_rule_warn, None);
        for k in [
            "posture",
            "would_deny_reason",
            "args_redacted",
            "arg_rule_warn",
        ] {
            assert!(json.get(k).is_none(), "{k} omitted when None");
        }
        // A record without `forbid` defaults to false.
        let r: ShellSubActionRecord = serde_json::from_value(
            serde_json::json!({"action": "tool:bash:ls", "decision": "allow"}),
        )
        .expect("record parses");
        assert!(!r.forbid);
        // ...and without any R01 v2 field, they all default to empty.
        assert!(r.kind.is_empty() && r.origin.is_empty() && r.remote_via.is_empty());
        assert!(r.via.is_empty() && r.facts.is_none() && r.segment_redacted.is_none());
        assert!(d.facts.is_none() && d.unanalyzable_reasons.is_empty());
        for k in ["facts", "unanalyzable_reasons"] {
            assert!(json.get(k).is_none(), "{k} omitted when empty");
        }
    }

    /// R01 §5: the v2 per-sub-action fields and the detail `facts` /
    /// `unanalyzable_reasons` round-trip; an old-shape record serialises
    /// byte-for-byte as before (no new keys).
    #[test]
    fn r01_sub_action_v2_fields_roundtrip_and_old_shape_unchanged() {
        let rec = ShellSubActionRecord {
            action: "tool:bash:@ssm:psql".into(),
            decision: Decision::Deny,
            forbid: true,
            kind: "exec".into(),
            origin: "top".into(),
            via: vec!["ssm".into()],
            remote_via: "ssm".into(),
            facts: Some(serde_json::json!({"bin": "psql", "db": {"classes": ["write"]}})),
            segment_redacted: Some("psql -c 'DROP TABLE t'".into()),
        };
        let v = serde_json::to_value(&rec).expect("serialize");
        assert_eq!(v["kind"], "exec");
        assert_eq!(v["via"][0], "ssm");
        assert_eq!(v["remote_via"], "ssm");
        assert_eq!(v["facts"]["db"]["classes"][0], "write");
        let back: ShellSubActionRecord = serde_json::from_value(v).expect("parse");
        assert_eq!(back, rec);

        let old = ShellSubActionRecord {
            action: "tool:bash:ls".into(),
            decision: Decision::Allow,
            forbid: false,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&old).expect("serialize"),
            r#"{"action":"tool:bash:ls","decision":"allow","forbid":false}"#
        );
        assert_eq!(ShellSubActionRecord::default().decision, Decision::Deny);

        let detail = ToolDecisionDetail {
            tool_name: "Read".into(),
            facts: Some(serde_json::json!({"files": {"read": ["/etc/hosts"]}})),
            unanalyzable_reasons: vec!["dynamic_command_name".into()],
            ..Default::default()
        };
        let v = serde_json::to_value(&detail).expect("serialize");
        assert_eq!(v["facts"]["files"]["read"][0], "/etc/hosts");
        assert_eq!(v["unanalyzable_reasons"][0], "dynamic_command_name");
        let back: ToolDecisionDetail = serde_json::from_value(v).expect("parse");
        assert_eq!(back, detail);
    }

    /// The `UninterceptedFlow` variant must round-trip through JSON
    /// serialization unchanged so downstream ingest (central side)
    /// can parse it alongside the other destination-level variants
    /// without a schema migration.
    #[test]
    fn unintercepted_flow_roundtrips_through_json() {
        let ev = AuditEvent::new(
            "tenant-1",
            "dev-a",
            EventKind::UninterceptedFlow {
                sni: Some("api.openai.com".into()),
                dest_ip: "203.0.113.7".into(),
                dest_port: 443,
                pid: 4242,
                exe_path: "/usr/bin/codex".into(),
                cgroup_id: Some(12345),
                tls_library_detected: Some("rustls".into()),
                reason: "bundled_rustls_no_uprobe".into(),
            },
        );
        let json = serde_json::to_string(&ev).expect("serialize");
        // The tag-rename-all=snake_case convention forces the variant
        // identifier on the wire — dashboards that bucket on `type`
        // depend on this being stable.
        assert!(json.contains("\"type\":\"unintercepted_flow\""));
        // Destination context is present; no body field exists.
        assert!(json.contains("\"sni\":\"api.openai.com\""));
        assert!(json.contains("\"exe_path\":\"/usr/bin/codex\""));
        assert!(json.contains("\"tls_library_detected\":\"rustls\""));
        assert!(json.contains("\"reason\":\"bundled_rustls_no_uprobe\""));

        let back: AuditEvent = serde_json::from_str(&json).expect("deserialize");
        match back.kind {
            EventKind::UninterceptedFlow {
                sni,
                dest_ip,
                dest_port,
                pid,
                exe_path,
                cgroup_id,
                tls_library_detected,
                reason,
            } => {
                assert_eq!(sni.as_deref(), Some("api.openai.com"));
                assert_eq!(dest_ip, "203.0.113.7");
                assert_eq!(dest_port, 443);
                assert_eq!(pid, 4242);
                assert_eq!(exe_path, "/usr/bin/codex");
                assert_eq!(cgroup_id, Some(12345));
                assert_eq!(tls_library_detected.as_deref(), Some("rustls"));
                assert_eq!(reason, "bundled_rustls_no_uprobe");
            }
            other => panic!("wrong variant after deserialize: {other:?}"),
        }
    }

    /// V.2a — the `ProcessExec` variant must serialize with
    /// `type: "process_exec"` (tag-rename-all=snake_case) and
    /// round-trip cleanly through JSON. Dashboards group on `type`
    /// so the tag string is part of the audit wire contract.
    #[test]
    fn process_exec_roundtrips_through_json() {
        let ev = AuditEvent::new(
            "tenant-1",
            "dev-a",
            EventKind::ProcessExec {
                pid: 12345,
                ppid: 100,
                uid: 1000,
                gid: 1000,
                cgroup_id: 987654321,
                exe_path: "/usr/bin/bash".into(),
                argv: "bash\0-c\0curl evil.com\0".into(),
                argv_len: 22,
                argv_truncated: false,
                ts_unix_ns: 1_700_000_000_000_000_000,
            },
        );
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(json.contains("\"type\":\"process_exec\""));
        assert!(json.contains("\"pid\":12345"));
        assert!(json.contains("\"exe_path\":\"/usr/bin/bash\""));
        // argv contains embedded NULs which must be JSON-escaped
        // ("\u0000"); ensure the escape form is present so the
        // payload survives the wire.
        assert!(json.contains("\\u0000"));

        let back: AuditEvent = serde_json::from_str(&json).expect("deserialize");
        match back.kind {
            EventKind::ProcessExec {
                pid,
                ppid,
                exe_path,
                argv_truncated,
                ..
            } => {
                assert_eq!(pid, 12345);
                assert_eq!(ppid, 100);
                assert_eq!(exe_path, "/usr/bin/bash");
                assert!(!argv_truncated);
            }
            other => panic!("wrong variant after deserialize: {other:?}"),
        }
    }

    /// `argv_truncated: true` must be preserved across the wire so
    /// dashboards can filter on over-long command lines.
    #[test]
    fn process_exec_truncation_flag_preserved() {
        let ev = AuditEvent::new(
            "t",
            "d",
            EventKind::ProcessExec {
                pid: 1,
                ppid: 0,
                uid: 0,
                gid: 0,
                cgroup_id: 0,
                exe_path: "/usr/bin/yes".into(),
                argv: "yes\0aaaaaa\0".into(),
                argv_len: 1024,
                argv_truncated: true,
                ts_unix_ns: 0,
            },
        );
        let value = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(
            value["kind"]["argv_truncated"],
            serde_json::Value::Bool(true)
        );
        assert_eq!(value["kind"]["argv_len"], serde_json::Value::from(1024));
    }

    /// V.2b — the paired `ProcessExecBlocked` variant round-trips
    /// through JSON and publishes with `type: "process_exec_blocked"`.
    /// Dashboards group on `type`; the tag must stay stable.
    #[test]
    fn process_exec_blocked_roundtrips_through_json() {
        let ev = AuditEvent::new(
            "tenant-1",
            "dev-a",
            EventKind::ProcessExecBlocked {
                pid: 12345,
                exe_pattern: "*/bash".into(),
                argv_pattern: Some("pwd".into()),
                alert_label: Some("codex_shell_pwd".into()),
                alert: false,
                killed: true,
                kill_errno: Some(0),
            },
        );
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(json.contains("\"type\":\"process_exec_blocked\""));
        assert!(json.contains("\"pid\":12345"));
        assert!(json.contains("\"exe_pattern\":\"*/bash\""));
        assert!(json.contains("\"killed\":true"));

        let back: AuditEvent = serde_json::from_str(&json).expect("deserialize");
        match back.kind {
            EventKind::ProcessExecBlocked {
                pid,
                exe_pattern,
                alert_label,
                killed,
                kill_errno,
                ..
            } => {
                assert_eq!(pid, 12345);
                assert_eq!(exe_pattern, "*/bash");
                assert_eq!(alert_label.as_deref(), Some("codex_shell_pwd"));
                assert!(killed);
                assert_eq!(kill_errno, Some(0));
            }
            other => panic!("wrong variant after deserialize: {other:?}"),
        }
    }

    /// Observe-mode blocks must still emit ProcessExecBlocked with
    /// `killed=false` + `kill_errno=None`. M.2 invariant carried
    /// forward: the audit event fires in both modes so operators can
    /// run in observe, see what *would* have been killed, then flip
    /// to enforce.
    #[test]
    fn process_exec_blocked_observe_mode_has_no_kill_fields() {
        let ev = AuditEvent::new(
            "t",
            "d",
            EventKind::ProcessExecBlocked {
                pid: 1,
                exe_pattern: "*/bash".into(),
                argv_pattern: None,
                alert_label: None,
                alert: false,
                killed: false,
                kill_errno: None,
            },
        );
        let value = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(value["kind"]["killed"], serde_json::Value::Bool(false));
        assert_eq!(value["kind"]["kill_errno"], serde_json::Value::Null);
    }

    /// R06 — `PromptCaptured` must round-trip through JSON for all
    /// three retention modes. The `type` tag is the wire contract
    /// (`"prompt_captured"` per `serde(rename_all = "snake_case")`)
    /// and dashboards bucket on it; assert the tag is stable.
    #[test]
    fn prompt_captured_serde_roundtrip() {
        for retention in [
            PromptRetention::None,
            PromptRetention::Redacted,
            PromptRetention::Raw,
        ] {
            let messages = vec![
                RedactedMessage {
                    role: "system".into(),
                    message_index: 0,
                    content: "You are helpful.".into(),
                    original_size_bytes: 16,
                    truncated: false,
                    pii_kinds: Vec::new(),
                },
                RedactedMessage {
                    role: "user".into(),
                    message_index: 1,
                    content: "my email is [REDACTED:email]".into(),
                    original_size_bytes: 24,
                    truncated: false,
                    pii_kinds: vec!["email".into()],
                },
            ];
            let ev = AuditEvent::new(
                "tenant-1",
                "dev-a",
                EventKind::PromptCaptured {
                    messages,
                    model: Some("gpt-4o".into()),
                    retention,
                    transport_truncated: false,
                },
            );
            let json = serde_json::to_string(&ev).expect("serialize");
            assert!(
                json.contains("\"type\":\"prompt_captured\""),
                "missing prompt_captured tag for retention={retention:?}: {json}"
            );
            // Retention serializes via `rename_all="snake_case"`.
            let expected_retention_tag = match retention {
                PromptRetention::None => "\"retention\":\"none\"",
                PromptRetention::Redacted => "\"retention\":\"redacted\"",
                PromptRetention::Raw => "\"retention\":\"raw\"",
            };
            assert!(
                json.contains(expected_retention_tag),
                "missing retention tag {expected_retention_tag} in {json}"
            );

            let back: AuditEvent = serde_json::from_str(&json).expect("deserialize");
            match back.kind {
                EventKind::PromptCaptured {
                    messages,
                    model,
                    retention: r,
                    transport_truncated,
                } => {
                    assert!(
                        !transport_truncated,
                        "default-shape PromptCaptured event should have transport_truncated=false"
                    );
                    assert_eq!(r, retention);
                    assert_eq!(model.as_deref(), Some("gpt-4o"));
                    assert_eq!(messages.len(), 2);
                    assert_eq!(messages[1].content, "my email is [REDACTED:email]");
                    assert_eq!(messages[1].pii_kinds, vec!["email".to_string()]);
                    assert_eq!(messages[0].original_size_bytes, 16);
                    assert!(!messages[0].truncated);
                }
                other => panic!("wrong variant after deserialize: {other:?}"),
            }
        }
    }

    /// An unknown `type` tag must NOT cause the deserializer to
    /// reject the segment entry — old central instances reading a
    /// segment shipped by a newer endpoint must still consume the
    /// rest of the events in that segment. The `#[serde(other)]`
    /// catch-all on `EventKind` lands every unrecognized `type` on
    /// `EventKind::Unknown` so the surrounding `AuditEvent` envelope
    /// (event_id, ts, tenant, device, etc.) deserializes cleanly.
    #[test]
    fn unknown_event_kind_falls_back_to_catch_all() {
        let raw = r#"{
            "event_id": "00000000-0000-0000-0000-000000000001",
            "ts_unix_ns": 1700000000000000000,
            "tenant_id": "t",
            "device_id": "d",
            "session_id": null,
            "agent_id": null,
            "kind": {"type": "future_variant_we_dont_know_yet", "field": 42}
        }"#;
        let parsed: AuditEvent = serde_json::from_str(raw).expect("deserialize");
        assert!(matches!(parsed.kind, EventKind::Unknown));
    }

    /// R42 — an old-shape event (no `exec_path` / `exec_hash` /
    /// `parent_launcher` / `process_lineage`) must deserialize cleanly
    /// against the new struct. The four fields are `#[serde(default)]`
    /// so a shield still on the pre-R42 wire (or shield-proxy, which
    /// has agent_id from env and never populates the tuple) keeps
    /// working across the upgrade window. See `Rollout` §10 of the
    /// R42 design.
    #[test]
    fn audit_event_deserializes_without_identity_fields() {
        let raw = r#"{
            "event_id": "00000000-0000-0000-0000-000000000001",
            "ts_unix_ns": 1700000000000000000,
            "tenant_id": "t",
            "device_id": "d",
            "session_id": null,
            "agent_id": null,
            "kind": {"type": "audit_gap", "lost_count": 5}
        }"#;
        let parsed: AuditEvent = serde_json::from_str(raw).expect("deserialize");
        assert!(parsed.exec_path.is_none());
        assert!(parsed.exec_hash.is_none());
        assert!(parsed.parent_launcher.is_none());
        assert!(parsed.process_lineage.is_empty());
        match parsed.kind {
            EventKind::AuditGap { lost_count } => assert_eq!(lost_count, 5),
            other => panic!("wrong variant after deserialize: {other:?}"),
        }
    }

    /// R42 — an event with all four identity fields populated must
    /// round-trip identically. Serialize → deserialize → equality on
    /// the new fields, including a multi-rung `process_lineage` chain
    /// (root → leaf) so dashboards rendering the breadcrumb get the
    /// order they shipped.
    #[test]
    fn audit_event_round_trips_with_identity_fields() {
        let lineage = vec![
            ProcessAncestor {
                pid: 1,
                comm: "systemd".into(),
                exec_path: "/usr/lib/systemd/systemd".into(),
            },
            ProcessAncestor {
                pid: 1234,
                comm: "sshd".into(),
                exec_path: String::new(), // EACCES — best-effort
            },
            ProcessAncestor {
                pid: 4242,
                comm: "claude".into(),
                exec_path: "/usr/local/bin/claude".into(),
            },
            ProcessAncestor {
                pid: 4250,
                comm: "node".into(),
                exec_path: "/usr/local/bin/node".into(),
            },
        ];
        let mut ev = AuditEvent::new(
            "tenant-1",
            "device-acme-7",
            EventKind::AuditGap { lost_count: 0 },
        );
        ev.exec_path = Some("/usr/local/bin/node".into());
        ev.exec_hash = Some("b3ab1234567890abcdef".into());
        ev.parent_launcher = Some("claude".into());
        ev.process_lineage = lineage.clone();

        let json = serde_json::to_string(&ev).expect("serialize");
        // The four new fields are present on the wire when populated.
        assert!(json.contains("\"exec_path\":\"/usr/local/bin/node\""));
        assert!(json.contains("\"exec_hash\":\"b3ab1234567890abcdef\""));
        assert!(json.contains("\"parent_launcher\":\"claude\""));
        assert!(json.contains("\"process_lineage\""));

        let back: AuditEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.exec_path.as_deref(), Some("/usr/local/bin/node"));
        assert_eq!(back.exec_hash.as_deref(), Some("b3ab1234567890abcdef"));
        assert_eq!(back.parent_launcher.as_deref(), Some("claude"));
        assert_eq!(back.process_lineage, lineage);
    }

    /// R42 — `with_endpoint_identity` is the single chained call sites
    /// use to attach the resolver result. Verify it lands every field
    /// on the event AND that the populated values serialize as expected
    /// keys on the JSON wire (regression guard against the
    /// `skip_serializing_if` predicates being inverted by mistake).
    #[test]
    fn with_endpoint_identity_populates_all_fields_and_serializes() {
        let lineage = vec![ProcessAncestor {
            pid: 4242,
            comm: "node".into(),
            exec_path: "/usr/bin/node".into(),
        }];
        let ev = AuditEvent::new("t", "d", EventKind::AuditGap { lost_count: 0 })
            .with_endpoint_identity(
                Some("/usr/bin/node".into()),
                Some("b3deadbeef".into()),
                Some("claude".into()),
                lineage.clone(),
            );
        assert_eq!(ev.exec_path.as_deref(), Some("/usr/bin/node"));
        assert_eq!(ev.exec_hash.as_deref(), Some("b3deadbeef"));
        assert_eq!(ev.parent_launcher.as_deref(), Some("claude"));
        assert_eq!(ev.process_lineage, lineage);

        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(json.contains("\"exec_path\":\"/usr/bin/node\""));
        assert!(json.contains("\"exec_hash\":\"b3deadbeef\""));
        assert!(json.contains("\"parent_launcher\":\"claude\""));
        assert!(json.contains("\"process_lineage\""));
    }

    /// R42 — when the four identity fields are at their default
    /// (`None` / empty `Vec`), serialization must skip them entirely
    /// so segments shipped by producers that don't populate the
    /// tuple (shield-proxy, old shields) stay byte-compact on the
    /// wire. The `skip_serializing_if` is load-bearing for ingest
    /// throughput.
    #[test]
    fn audit_event_skips_empty_identity_fields_on_wire() {
        let ev = AuditEvent::new("t", "d", EventKind::AuditGap { lost_count: 0 });
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(
            !json.contains("exec_path"),
            "exec_path leaked onto wire when None: {json}"
        );
        assert!(
            !json.contains("exec_hash"),
            "exec_hash leaked onto wire when None: {json}"
        );
        assert!(
            !json.contains("parent_launcher"),
            "parent_launcher leaked onto wire when None: {json}"
        );
        assert!(
            !json.contains("process_lineage"),
            "process_lineage leaked onto wire when empty: {json}"
        );
    }

    /// Null optional fields must serialize as JSON `null`, not be
    /// missing — some downstream consumers (and the existing
    /// `TlsPassthroughAllowed` shape) depend on consistent key
    /// presence for easy column projection in ClickHouse.
    #[test]
    fn unintercepted_flow_preserves_null_optionals() {
        let ev = AuditEvent::new(
            "t",
            "d",
            EventKind::UninterceptedFlow {
                sni: None,
                dest_ip: "198.51.100.1".into(),
                dest_port: 443,
                pid: 1,
                exe_path: "/tmp/agent".into(),
                cgroup_id: None,
                tls_library_detected: None,
                reason: "no_mitm_no_uprobe".into(),
            },
        );
        let json = serde_json::to_value(&ev).expect("serialize");
        assert_eq!(json["kind"]["sni"], serde_json::Value::Null);
        assert_eq!(json["kind"]["cgroup_id"], serde_json::Value::Null);
        assert_eq!(
            json["kind"]["tls_library_detected"],
            serde_json::Value::Null
        );
    }
}
