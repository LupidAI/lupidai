//! One-shot builder that wires the full endpoint audit pipeline:
//! sink → flusher (with `OnFinalize` that hands off to shipper) → shipper.
//!
//! Typical daemon startup:
//! ```ignore
//! let pipeline = AuditPipeline::start(AuditPipelineConfig {
//!     segment_dir: "/var/lib/agentum/audit/segments".into(),
//!     key_path: "/var/lib/agentum/keys/device.ed25519".into(),
//!     central_url: "https://central.corp/v1/logs".into(),
//!     ..Default::default()
//! })?;
//! // producers use agentum_audit::endpoint::try_emit(...)
//! ```
//!
//! Keeps the crate's public surface small: one constructor, one handle.

use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;

use super::flusher::{self, FlusherConfig, FlusherHandle};
use super::global::{self, DeviceContext};
use super::key::{KeyError, SigningKey};
use super::segment::SegmentManifest;
use super::shipper::{self, ReqwestTransport, ShipperConfig, ShipperHandle, Transport};
use super::sink::{AuditSink, AuditSinkConfig};

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("key: {0}")]
    Key(#[from] KeyError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("global audit sink already installed")]
    AlreadyInstalled,
    #[error("transport: {0}")]
    Transport(String),
}

pub struct AuditPipelineConfig {
    pub sink: AuditSinkConfig,
    pub flusher: FlusherConfig,
    pub shipper: ShipperConfig,
    pub key_path: PathBuf,
}

impl Default for AuditPipelineConfig {
    fn default() -> Self {
        Self {
            sink: AuditSinkConfig::default(),
            flusher: FlusherConfig::default(),
            shipper: ShipperConfig::default(),
            key_path: PathBuf::from("/var/lib/agentum/keys/device.ed25519"),
        }
    }
}

pub struct AuditPipeline {
    pub sink: AuditSink,
    _flusher: FlusherHandle,
    pub(crate) shipper: Option<ShipperHandle>,
}

impl AuditPipeline {
    /// Wake the shipper from a chain-paused sleep. Used by self-heal
    /// and by in-process operator tooling that triggers a central-side reset.
    /// No-op if the pipeline was built without a shipper.
    pub fn kick_shipper(&self) {
        if let Some(s) = &self.shipper {
            s.kick();
        }
    }
}

impl AuditPipeline {
    /// Build + start with the default [`ReqwestTransport`].
    pub fn start(cfg: AuditPipelineConfig) -> Result<Self, PipelineError> {
        let transport: Arc<dyn Transport> = Arc::new(
            ReqwestTransport::with_credentials(
                std::time::Duration::from_secs(10),
                cfg.shipper.device_key_file.clone(),
                cfg.shipper.service_secret.clone(),
                cfg.shipper.service_tenant.clone(),
            )
            .map_err(|e| PipelineError::Transport(e.to_string()))?,
        );
        Self::start_with_transport(cfg, transport)
    }

    /// Same, but caller provides the transport (tests + air-gap deployments
    /// that want a file-drop transport).
    pub fn start_with_transport(
        cfg: AuditPipelineConfig,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, PipelineError> {
        let key = SigningKey::load_or_generate(&cfg.key_path)?;

        let (sink, rx) = AuditSink::new(&cfg.sink);

        let shipper = shipper::spawn(transport, cfg.shipper)?;

        // Re-enqueue segments stranded from a previous process. Without
        // this, any segment finalized before a crash/restart sits on disk
        // forever and is never shipped to central. Ordering matters: the
        // shipper channel exists (so segments are buffered for the worker
        // loop), and the flusher has not yet started (so no new `OnFinalize`
        // callback can race ahead of these recovered segments — seq order is
        // preserved).
        let recovered = match super::segment::list_existing_segments(&cfg.flusher.segment_dir) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    target: "agentum::audit::endpoint",
                    error = %e,
                    dir = %cfg.flusher.segment_dir.display(),
                    "R13: failed to scan segment dir on startup — orphaned segments may remain on disk"
                );
                Vec::new()
            }
        };
        if !recovered.is_empty() {
            let scanned = recovered.len();
            let mut enqueued = 0usize;
            for (m, p) in recovered {
                if shipper.tx.try_send((m, p)).is_ok() {
                    enqueued += 1;
                } else {
                    // Channel saturated (1024-bucket bound). Drop the
                    // overflow; back-pressure must not block startup. The
                    // next restart will pick them up again — disk presence
                    // ≡ unshipped.
                    tracing::warn!(
                        target: "agentum::audit::endpoint",
                        scanned, enqueued,
                        "R13: shipper channel full during recovery; remaining segments will retry on next restart"
                    );
                    break;
                }
            }
            tracing::info!(
                target: "agentum::audit::endpoint",
                scanned, enqueued,
                "R13: re-enqueued stranded segments on startup"
            );
        }

        let ship_tx = shipper.tx.clone();
        let on_finalize: flusher::OnFinalize = Arc::new(move |m: SegmentManifest, p: PathBuf| {
            let _ = ship_tx.try_send((m, p));
        });

        let flusher = flusher::spawn(rx, key, cfg.flusher, Some(on_finalize))?;

        Ok(Self {
            sink,
            _flusher: flusher,
            shipper: Some(shipper),
        })
    }

    /// Register this pipeline's sink as the process-wide [`global`] so that
    /// producers across crates can call [`super::try_emit`] without
    /// threading a handle. Kept out of `start` because the `OnceLock` write
    /// keeps a `Sender` clone alive for the process lifetime — tests that
    /// want the pipeline to shut down cleanly (join threads on drop) must
    /// NOT call this.
    pub fn install_global(&self) -> Result<(), PipelineError> {
        global::install_global(self.sink.clone()).map_err(|_| PipelineError::AlreadyInstalled)
    }

    /// Install a device-context pointer alongside the sink. Same lifecycle
    /// note as [`Self::install_global`].
    pub fn install_device_context(&self, ctx: DeviceContext) -> Result<(), PipelineError> {
        global::install_device_context(ctx).map_err(|_| PipelineError::AlreadyInstalled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::event::{AuditEvent, Decision, EventKind};
    use crate::endpoint::segment::SegmentWriter;
    use crate::endpoint::shipper::{ShipOutcome, Transport};
    use crate::endpoint::sink::AuditSinkConfig;
    use parking_lot::Mutex;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;

    /// Transport that records every (url, body) pair and always reports
    /// `Accepted`. Lets the recovery test observe how many segments the
    /// shipper actually drained from the disk on startup.
    struct RecordingTransport {
        posted: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Transport for RecordingTransport {
        fn post(&self, _url: &str, body: &[u8], _ct: &str) -> ShipOutcome {
            self.posted.lock().push(body.to_vec());
            ShipOutcome::Accepted
        }
    }

    type PostedBodies = Arc<Mutex<Vec<Vec<u8>>>>;

    fn recording_transport() -> (Arc<dyn Transport>, PostedBodies) {
        let posted: PostedBodies = Arc::new(Mutex::new(Vec::new()));
        let t: Arc<dyn Transport> = Arc::new(RecordingTransport {
            posted: Arc::clone(&posted),
        });
        (t, posted)
    }

    fn evt(n: u64) -> AuditEvent {
        let mut e = AuditEvent::new(
            "t",
            "d",
            EventKind::DecisionEmitted {
                decision: Decision::Allow,
                matched_policy_ids: vec![],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: true,
                eval_duration_ns: n,
                detail: None,
            },
        );
        e.ts_unix_ns = 1_000 + n;
        e
    }

    fn write_one_segment(w: &mut SegmentWriter, key: &SigningKey, n: u64) {
        w.append(&evt(n)).unwrap();
        w.finalize(key).unwrap().unwrap();
    }

    #[test]
    fn recovers_orphan_segments_on_startup() {
        let tmp = TempDir::new().unwrap();
        let seg_dir = tmp.path().join("segments");
        std::fs::create_dir_all(&seg_dir).unwrap();
        let key_path = tmp.path().join("k.ed25519");
        let key = SigningKey::load_or_generate(&key_path).unwrap();

        // Pre-seed three finalized segments out-of-band, mimicking a previous
        // process that crashed after finalize but before ship.
        {
            let mut w = SegmentWriter::open(&seg_dir).unwrap();
            write_one_segment(&mut w, &key, 1);
            write_one_segment(&mut w, &key, 2);
            write_one_segment(&mut w, &key, 3);
        }
        // Sanity: 3 .sig files visible on disk before startup.
        let sig_count = std::fs::read_dir(&seg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sig"))
            .count();
        assert_eq!(sig_count, 3, "test fixture should have written 3 segments");

        // Start a fresh pipeline pointing at the same dir.
        let (transport, posted) = recording_transport();
        let cfg = AuditPipelineConfig {
            sink: AuditSinkConfig::default(),
            flusher: super::flusher::FlusherConfig {
                segment_dir: seg_dir.clone(),
                ..super::flusher::FlusherConfig::default()
            },
            shipper: super::shipper::ShipperConfig {
                central_url: "http://mock".into(),
                quarantine_dir: tmp.path().join("quar"),
                ..super::shipper::ShipperConfig::default()
            },
            key_path,
        };
        let _pipeline = AuditPipeline::start_with_transport(cfg, transport).unwrap();

        // Wait up to 5s for the shipper to drain.
        for _ in 0..50 {
            if posted.lock().len() >= 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            posted.lock().len(),
            3,
            "shipper should have POSTed all 3 recovered segments"
        );

        // Accepted segments are deleted from disk.
        let remaining = std::fs::read_dir(&seg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let ext = e
                    .path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(String::from);
                matches!(ext.as_deref(), Some("seg") | Some("idx") | Some("sig"))
            })
            .count();
        assert_eq!(
            remaining, 0,
            "all segment files should be deleted post-accept"
        );
    }

    #[test]
    fn missing_segment_dir_is_silent_on_startup() {
        // First run: no segment dir on disk yet. Pipeline must come up
        // without warning or error.
        let tmp = TempDir::new().unwrap();
        let seg_dir = tmp.path().join("segments-does-not-exist");
        let key_path = tmp.path().join("k.ed25519");

        let (transport, posted) = recording_transport();
        let cfg = AuditPipelineConfig {
            sink: AuditSinkConfig::default(),
            flusher: super::flusher::FlusherConfig {
                segment_dir: seg_dir.clone(),
                ..super::flusher::FlusherConfig::default()
            },
            shipper: super::shipper::ShipperConfig {
                central_url: "http://mock".into(),
                quarantine_dir: tmp.path().join("quar"),
                ..super::shipper::ShipperConfig::default()
            },
            key_path,
        };
        let _pipeline = AuditPipeline::start_with_transport(cfg, transport).unwrap();
        // No segments to ship.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(posted.lock().len(), 0);
    }
}
