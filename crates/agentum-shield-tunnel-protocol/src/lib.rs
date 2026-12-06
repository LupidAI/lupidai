//! Wire protocol for the Agentum Shield tunnel helper IPC channel.
//!
//! **Transport.** Length-prefixed (4-byte big-endian u32) JSON-RPC 2.0
//! messages over a Unix domain socket (macOS / Linux) or a named pipe
//! (Windows). The peer that accepts the connection is responsible for
//! authenticating its caller before reading the first frame — see the
//! [`PeerAuth`] trait at the bottom of this file for the contract.
//!
//! **Direction.** The IPC is bidirectional: the launcher is the authoritative
//! control plane and issues requests (`enroll`, `apply_policy`,
//! `health_check`, `shutdown`) to the helper; the helper streams
//! notifications (`flow_event`, `audit_event`) back to the launcher.
//! JSON-RPC notifications (no `id` field) are used for one-way events so
//! the helper does not block on responses for every intercepted flow.
//!
//! **Status.** This crate is public API for the `agentum-shield-tunnel`
//! helper binaries (future `crates/agentum-shield-tunnel`) which are
//! closed-source but can be replaced by third-party implementations that
//! honor this wire format. Everything in here is Apache-2.0.
//!
//! **Scope.** This crate defines types + method constants + framing
//! helpers. It intentionally does NOT implement the UDS/named-pipe
//! accept loop, peer authentication, or Cedar policy evaluation — those
//! live in the helper binaries and the launcher respectively.

use std::io;

use serde::{Deserialize, Serialize};
use thiserror::Error;

// ─── Protocol version ─────────────────────────────────────────────────────────

/// Semantic version of this wire protocol. Incremented on any
/// breaking change to the method set, parameter shapes, or error codes.
/// The helper and the launcher negotiate compatibility in the `enroll`
/// request — a mismatch aborts the handshake.
pub const PROTOCOL_VERSION: &str = "0.1.0";

// ─── Method names ────────────────────────────────────────────────────────────

/// Launcher → helper. Initial handshake. Helper replies with
/// [`EnrollResult`]. Required before any other method. A helper that
/// receives a second `enroll` on the same connection MUST error with
/// [`ErrorCode::AlreadyEnrolled`].
pub const METHOD_ENROLL: &str = "enroll";

/// Launcher → helper. Push a new Cedar policy version + device tool
/// policy snapshot. Helper atomically swaps its in-memory cache and
/// replies with [`ApplyPolicyResult`] (policy_hash confirming).
pub const METHOD_APPLY_POLICY: &str = "apply_policy";

/// Launcher → helper. Active health probe. Helper replies with
/// [`HealthCheckResult`] summarizing its current activation state
/// (SE loaded, callouts registered, etc.). Also used by the launcher's
/// supervisor to decide when to restart the helper process.
pub const METHOD_HEALTH_CHECK: &str = "health_check";

/// Launcher → helper. Graceful shutdown request. Helper drains pending
/// flow events, unloads kernel hooks, and closes the IPC. No response
/// is expected (the connection will be dropped).
pub const METHOD_SHUTDOWN: &str = "shutdown";

/// Helper → launcher (notification, no response). Streaming per-flow
/// enforcement decision record. Payload: [`FlowEventParams`].
pub const METHOD_FLOW_EVENT: &str = "flow_event";

/// Helper → launcher (notification, no response). Audit event that
/// must be forwarded to the central audit pipeline. Payload:
/// [`AuditEventParams`]. The launcher is expected to route this
/// into the existing `audit_buffer` → `/api/v1/audit/ingest/batch`
/// path so events from the helper land in the same audit store
/// as everything else.
pub const METHOD_AUDIT_EVENT: &str = "audit_event";

// ─── JSON-RPC 2.0 envelope types ─────────────────────────────────────────────

/// A JSON-RPC 2.0 request. `id` is present for calls that expect a
/// response, absent for notifications.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcRequest {
    pub jsonrpc: JsonRpcVersion,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub params: Option<serde_json::Value>,
    /// Missing `id` ⇒ this is a notification (no response expected).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub id: Option<RequestId>,
}

/// A JSON-RPC 2.0 response. Exactly one of `result` / `error` is set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcResponse {
    pub jsonrpc: JsonRpcVersion,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub error: Option<JsonRpcError>,
    pub id: RequestId,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JsonRpcVersion;

impl Serialize for JsonRpcVersion {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("2.0")
    }
}

impl<'de> Deserialize<'de> for JsonRpcVersion {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s == "2.0" {
            Ok(JsonRpcVersion)
        } else {
            Err(serde::de::Error::custom(format!(
                "unsupported jsonrpc version: {s} (expected \"2.0\")"
            )))
        }
    }
}

/// JSON-RPC request ids may be strings or integers per the spec.
/// We normalize on UUID v4 for requests from the launcher — fixed
/// size, globally unique, trivially correlatable in logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RequestId {
    /// Canonical launcher-side representation.
    Uuid(uuid::Uuid),
    /// Accept arbitrary strings for interop (third-party helpers may send anything).
    Str(String),
    /// Accept integers for interop.
    Num(i64),
}

impl RequestId {
    pub fn new() -> Self {
        Self::Uuid(uuid::Uuid::new_v4())
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub data: Option<serde_json::Value>,
}

/// Error codes: JSON-RPC reserved range (-32768..-32000) + Agentum-specific
/// codes above -32000. See <https://www.jsonrpc.org/specification#error_object>.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    // Standard JSON-RPC reserved codes:
    ParseError = -32700,
    InvalidRequest = -32600,
    MethodNotFound = -32601,
    InvalidParams = -32602,
    InternalError = -32603,

    // Agentum-specific codes (must be > -32000 to not collide with reserved):
    /// Helper received an `enroll` while already enrolled.
    AlreadyEnrolled = -31999,
    /// Protocol version mismatch between launcher and helper.
    ProtocolMismatch = -31998,
    /// Method called before `enroll` completed.
    NotEnrolled = -31997,
    /// Peer authentication failed at the IPC transport layer.
    PeerAuthFailed = -31996,
    /// Policy apply failed — included in `data` is the underlying error.
    PolicyApplyFailed = -31995,
}

impl ErrorCode {
    #[inline]
    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

// ─── Method param + result types ─────────────────────────────────────────────

/// `enroll` params. Launcher tells the helper: this is you, here's who's
/// calling, here's what I want you to do.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrollParams {
    /// Wire protocol version the launcher speaks. Helper compares against
    /// [`PROTOCOL_VERSION`]. Major-version mismatch ⇒ reject with
    /// [`ErrorCode::ProtocolMismatch`].
    pub protocol_version: String,
    /// Opaque device id issued by the Agentum control plane. Helper uses
    /// this as the tenant/device scope for every audit event it emits.
    pub device_id: String,
    /// Tenant UUID. Populated so outgoing audit events carry the same
    /// tenant attribution the launcher would set.
    pub tenant_id: String,
    /// Gateway proxy port to redirect intercepted TLS to (e.g. 7070).
    pub gateway_port: u16,
    /// Launcher's own advertised IPC build metadata — lets the helper log
    /// which launcher version it's peered with (for support triage).
    #[serde(default)]
    pub launcher_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrollResult {
    /// Protocol version the helper speaks. Must match launcher's.
    pub protocol_version: String,
    /// Helper build info — reported back for ops visibility.
    pub helper_version: String,
    /// Platform + enforcement-layer tuple, e.g. "macos/netransparent-proxy"
    /// or "windows/wfp-callout". Stable strings for dashboards.
    pub platform: String,
    /// Capabilities the helper supports on this platform (subset of
    /// [`HelperCapability`]). The launcher uses this to decide which
    /// policy features to enable.
    pub capabilities: Vec<HelperCapability>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum HelperCapability {
    /// System-wide TCP redirect. Required for baseline enforcement.
    TcpRedirect,
    /// UDP redirect / DROP. Required to force QUIC fallback to TCP.
    UdpRedirect,
    /// Inline per-flow Cedar policy evaluation (fail-closed).
    FlowPolicyEval,
    /// Per-flow telemetry (source/dest/bytes). Off by default on
    /// Windows for privacy compliance unless explicitly opted in.
    FlowTelemetry,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApplyPolicyParams {
    /// Cedar policy source, concatenated. Helper parses + prepares an
    /// authorizer. Same format the launcher pulls from the control plane.
    pub cedar_policy: String,
    /// Device tool policy snapshot (JSON — same shape as
    /// `DeviceToolPolicy` on the Rust side).
    pub device_tool_policy: serde_json::Value,
    /// Policy hash the launcher expects the helper to confirm. Helper
    /// echoes in [`ApplyPolicyResult::policy_hash`].
    pub policy_hash: String,
    /// Monotonic policy version (Cedar hash, git rev, or similar).
    pub policy_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApplyPolicyResult {
    /// Echoed policy hash — launcher asserts this equals what it sent.
    pub policy_hash: String,
    /// When the new policy became active (RFC3339).
    pub applied_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthCheckResult {
    pub healthy: bool,
    /// If `healthy == false`, human-readable reason for dashboards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub uptime_secs: u64,
    /// Currently-enforced policy hash (or empty if no policy yet).
    #[serde(default)]
    pub policy_hash: String,
    /// Running count of flows processed since last helper start.
    pub flow_count: u64,
    /// Running count of flows denied since last helper start.
    pub denied_count: u64,
}

/// `flow_event` params. One-way notification emitted per intercepted
/// network flow (after policy eval). Launcher forwards to audit pipeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FlowEventParams {
    pub flow_id: uuid::Uuid,
    pub ts: chrono::DateTime<chrono::Utc>,
    /// Outcome of the policy evaluation for this flow.
    pub decision: FlowDecision,
    /// Process or agent id attributed to this flow (best-effort on each
    /// platform — macOS uses audit token, Windows uses PID→SID→agent
    /// lookup). Empty if attribution failed.
    #[serde(default)]
    pub agent_id: String,
    pub src_addr: String,
    pub dst_addr: String,
    pub dst_port: u16,
    pub protocol: FlowProtocol,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    /// Reason the decision was `Deny` or `Block`. Empty for `Allow`.
    #[serde(default)]
    pub deny_reason: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowDecision {
    Allow,
    Deny,
    /// Helper could not reach the launcher to eval, served from cache.
    AllowCached,
    /// Helper could not reach the launcher AND cache expired → fail-closed.
    DenyFailClosed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowProtocol {
    Tcp,
    Udp,
    Quic,
}

/// `audit_event` params. A one-way notification carrying an audit event
/// that must be forwarded to the central audit pipeline verbatim.
///
/// Shape mirrors the on-wire audit event the launcher already ships via
/// `/api/v1/audit/ingest/batch`. The launcher should NOT rewrite these —
/// the helper already has the right context (tenant_id from enroll,
/// agent_id from attribution, etc.) and rewriting opens a confusion
/// vector for operators correlating helper-side vs launcher-side events.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEventParams {
    pub event_type: String,
    pub ts: chrono::DateTime<chrono::Utc>,
    pub agent_id: String,
    pub session_id: String,
    pub tool: String,
    pub resource: String,
    pub outcome: String,
    #[serde(default)]
    pub detail: serde_json::Value,
}

// ─── Framing ─────────────────────────────────────────────────────────────────

/// Maximum single message size (4 MiB). Prevents a malicious peer from
/// claiming a multi-gigabyte frame and exhausting memory during read.
/// Chosen to comfortably fit the largest expected message (a full Cedar
/// policy push), which in practice is well under 1 MiB. Tune via a
/// future config knob if policies grow; for now, a hard ceiling is the
/// conservative choice.
pub const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// Encode a JSON-serializable value as a length-prefixed frame.
/// Layout: `[u32 BE length][JSON bytes]`.
///
/// Errors:
/// - serialization failure (shouldn't happen for well-typed inputs)
/// - frame exceeds [`MAX_FRAME_SIZE`]
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, ProtocolError> {
    let body = serde_json::to_vec(msg).map_err(ProtocolError::Serde)?;
    if body.len() > MAX_FRAME_SIZE {
        return Err(ProtocolError::FrameTooLarge {
            size: body.len(),
            max: MAX_FRAME_SIZE,
        });
    }
    // Safety: we just verified len <= MAX_FRAME_SIZE, which is < u32::MAX.
    let len = body.len() as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a length-prefixed frame. Enforces [`MAX_FRAME_SIZE`] before
/// allocating — a 4-byte length prefix claiming 4 GiB must error out
/// before we try to read that many bytes.
pub fn decode_frame<T: for<'de> Deserialize<'de>>(buf: &[u8]) -> Result<T, ProtocolError> {
    if buf.len() < 4 {
        return Err(ProtocolError::ShortFrame {
            have: buf.len(),
            need: 4,
        });
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtocolError::FrameTooLarge {
            size: len,
            max: MAX_FRAME_SIZE,
        });
    }
    if buf.len() < 4 + len {
        return Err(ProtocolError::ShortFrame {
            have: buf.len(),
            need: 4 + len,
        });
    }
    serde_json::from_slice(&buf[4..4 + len]).map_err(ProtocolError::Serde)
}

/// Read a single length-prefixed frame from a synchronous reader.
/// Enforces [`MAX_FRAME_SIZE`] before allocating the body buffer.
pub fn read_frame_sync<R: io::Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, ProtocolError> {
    let mut len_bytes = [0u8; 4];
    reader
        .read_exact(&mut len_bytes)
        .map_err(ProtocolError::Io)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtocolError::FrameTooLarge {
            size: len,
            max: MAX_FRAME_SIZE,
        });
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(ProtocolError::Io)?;
    serde_json::from_slice(&body).map_err(ProtocolError::Serde)
}

// ─── Peer authentication contract ────────────────────────────────────────────

/// Peer-auth contract for an accepted IPC connection. Concrete
/// implementations live in the helper binary (`agentum-shield-tunnel`)
/// because the OS API surface is platform-specific and requires private
/// frameworks (`NSXPCConnection.setCodeSigningRequirement:` on macOS,
/// `WinVerifyTrust` on Windows).
///
/// The trait is in this OSS crate so third-party implementations can
/// honor the same contract: *every accept side MUST verify the caller's
/// signing identity BEFORE reading the first frame*. PID-based auth
/// (`GetNamedPipeClientProcessId`, unix credential passing without
/// audit_token) is known-vulnerable to PID-spoofing races (Project
/// Zero has written up multiple Windows/Unix CVEs) and is not sufficient.
pub trait PeerAuth {
    /// Verify the remote peer is a binary we expect. Returns `Ok(())` to
    /// permit the connection, or `Err(…)` to reject before the first frame.
    ///
    /// Implementations should log the rejection reason — peer auth
    /// failures are an actionable security signal.
    fn verify(&self) -> Result<(), PeerAuthError>;
}

#[derive(Debug, Error)]
pub enum PeerAuthError {
    #[error("peer signature does not match expected identity: {0}")]
    SignatureMismatch(String),
    #[error("peer audit token could not be retrieved: {0}")]
    AuditTokenUnavailable(String),
    #[error("platform peer-auth API call failed: {0}")]
    Platform(String),
}

// ─── Errors ──────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("serde error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("frame too large: size={size} bytes, max={max} bytes")]
    FrameTooLarge { size: usize, max: usize },
    #[error("short frame: have {have} bytes, need {need}")]
    ShortFrame { have: usize, need: usize },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_is_semver_zero_one_zero() {
        // Anchored so a future bump is a visible diff on this line.
        assert_eq!(PROTOCOL_VERSION, "0.1.0");
    }

    #[test]
    fn method_names_are_snake_case_and_stable() {
        for m in [
            METHOD_ENROLL,
            METHOD_APPLY_POLICY,
            METHOD_HEALTH_CHECK,
            METHOD_SHUTDOWN,
            METHOD_FLOW_EVENT,
            METHOD_AUDIT_EVENT,
        ] {
            assert!(!m.is_empty());
            assert!(
                m.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "method name must be snake_case, got {m}"
            );
        }
    }

    #[test]
    fn jsonrpc_version_only_accepts_2_0() {
        let bad = r#""1.0""#;
        assert!(serde_json::from_str::<JsonRpcVersion>(bad).is_err());
        let good = r#""2.0""#;
        assert!(serde_json::from_str::<JsonRpcVersion>(good).is_ok());
    }

    #[test]
    fn request_round_trip() {
        let req = JsonRpcRequest {
            jsonrpc: JsonRpcVersion,
            method: METHOD_ENROLL.into(),
            params: Some(
                serde_json::to_value(EnrollParams {
                    protocol_version: PROTOCOL_VERSION.into(),
                    device_id: "dev-1".into(),
                    tenant_id: "00000000-0000-0000-0000-000000000001".into(),
                    gateway_port: 7070,
                    launcher_version: "dev".into(),
                })
                .unwrap(),
            ),
            id: Some(RequestId::Uuid(uuid::Uuid::nil())),
        };
        let bytes = serde_json::to_vec(&req).unwrap();
        let decoded: JsonRpcRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn notification_has_no_id() {
        // Notifications are structurally distinct: `id` absent.
        let note = JsonRpcRequest {
            jsonrpc: JsonRpcVersion,
            method: METHOD_FLOW_EVENT.into(),
            params: Some(serde_json::json!({"flow_id": "x"})),
            id: None,
        };
        let s = serde_json::to_string(&note).unwrap();
        assert!(
            !s.contains("\"id\""),
            "notification must not serialize an id field, got {s}"
        );
    }

    #[test]
    fn frame_round_trip() {
        let req = JsonRpcRequest {
            jsonrpc: JsonRpcVersion,
            method: METHOD_HEALTH_CHECK.into(),
            params: None,
            id: Some(RequestId::Num(42)),
        };
        let framed = encode_frame(&req).unwrap();
        assert!(framed.len() > 4);
        let decoded: JsonRpcRequest = decode_frame(&framed).unwrap();
        assert_eq!(decoded, req);
    }

    #[test]
    fn frame_rejects_oversize_length_prefix() {
        // 4-byte prefix claiming a 5 GiB frame — must error before
        // we try to allocate anything.
        let mut buf = Vec::with_capacity(4);
        buf.extend_from_slice(&(MAX_FRAME_SIZE as u32 + 1).to_be_bytes());
        let err = decode_frame::<serde_json::Value>(&buf).unwrap_err();
        match err {
            ProtocolError::FrameTooLarge { size, max } => {
                assert!(size > max);
                assert_eq!(max, MAX_FRAME_SIZE);
            }
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn frame_rejects_short_header() {
        let err = decode_frame::<serde_json::Value>(&[0u8; 3]).unwrap_err();
        matches!(err, ProtocolError::ShortFrame { .. });
    }

    #[test]
    fn frame_rejects_truncated_body() {
        // Claim 100 bytes, provide 4 (just the header).
        let mut buf = Vec::new();
        buf.extend_from_slice(&100u32.to_be_bytes());
        let err = decode_frame::<serde_json::Value>(&buf).unwrap_err();
        match err {
            ProtocolError::ShortFrame { have, need } => {
                assert_eq!(have, 4);
                assert_eq!(need, 104);
            }
            other => panic!("expected ShortFrame, got {other:?}"),
        }
    }

    #[test]
    fn error_codes_are_in_spec_ranges() {
        // JSON-RPC reserved: -32768..=-32000 for standard, Agentum
        // custom codes must be above -32000 (i.e. -31999..).
        assert_eq!(ErrorCode::ParseError.as_i32(), -32700);
        assert_eq!(ErrorCode::InvalidRequest.as_i32(), -32600);
        assert_eq!(ErrorCode::MethodNotFound.as_i32(), -32601);
        assert_eq!(ErrorCode::InvalidParams.as_i32(), -32602);
        assert_eq!(ErrorCode::InternalError.as_i32(), -32603);
        for c in [
            ErrorCode::AlreadyEnrolled,
            ErrorCode::ProtocolMismatch,
            ErrorCode::NotEnrolled,
            ErrorCode::PeerAuthFailed,
            ErrorCode::PolicyApplyFailed,
        ] {
            assert!(
                c.as_i32() > -32000,
                "Agentum custom error code must be > -32000: {c:?} = {}",
                c.as_i32()
            );
        }
    }

    #[test]
    fn enroll_result_capabilities_serialize_snake_case() {
        let caps = vec![
            HelperCapability::TcpRedirect,
            HelperCapability::UdpRedirect,
            HelperCapability::FlowPolicyEval,
            HelperCapability::FlowTelemetry,
        ];
        let json = serde_json::to_string(&caps).unwrap();
        assert!(json.contains("tcp_redirect"));
        assert!(json.contains("udp_redirect"));
        assert!(json.contains("flow_policy_eval"));
        assert!(json.contains("flow_telemetry"));
    }

    #[test]
    fn read_frame_sync_parses_valid_stream() {
        let req = JsonRpcRequest {
            jsonrpc: JsonRpcVersion,
            method: METHOD_SHUTDOWN.into(),
            params: None,
            id: Some(RequestId::Str("shutdown-1".into())),
        };
        let framed = encode_frame(&req).unwrap();
        let mut cursor = io::Cursor::new(framed);
        let decoded: JsonRpcRequest = read_frame_sync(&mut cursor).unwrap();
        assert_eq!(decoded, req);
    }
}
