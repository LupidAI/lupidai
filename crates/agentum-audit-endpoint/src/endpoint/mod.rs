//! Endpoint-side audit pipeline for Shield.
//!
//! Flow: producer call site → [`sink::AuditSink::emit`] → bounded flume MPSC →
//! dedicated flusher thread → rolling segments (O.2) → signed batches (O.2) →
//! OTLP shipper (O.3).
//!
//! Central-side store lives in `agentum_audit::store` /
//! `agentum_audit::flight_recorder` and is not involved on the endpoint. The two
//! halves share event types via [`event::AuditEvent`].

pub mod cipher;
pub mod event;
pub mod flusher;
pub mod global;
pub mod identity;
pub mod key;
pub mod log;
pub mod pipeline;
pub mod segment;
pub mod shipper;
pub mod sink;

pub use global::{
    device_context, global, install_device_context, install_global, try_emit, DeviceContext,
};
pub use pipeline::{AuditPipeline, AuditPipelineConfig, PipelineError};

pub use cipher::{
    is_v2_segment, read_segment_body, AesGcmCipher, CipherError, SegmentCipher, SEGMENT_MAGIC_V2,
};
pub use event::{
    AuditEvent, Decision, EventKind, ProcessAncestor, PromptRetention, RedactedMessage,
    ShellSubActionRecord, ToolDecisionDetail,
};
pub use flusher::{spawn as spawn_flusher, FlusherConfig, FlusherHandle, OnFinalize};
pub use key::{KeyError, SigningKey};
pub use segment::{merkle_root, SegmentManifest, SegmentWriter};
pub use shipper::{
    spawn as spawn_shipper, BreakerState, ReqwestTransport, ShipError, ShipOutcome, ShipperConfig,
    ShipperHandle, Transport,
};
pub use sink::{AuditSink, AuditSinkConfig, EmitError};
