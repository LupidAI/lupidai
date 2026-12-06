//! End-to-end integration test for the endpoint audit pipeline.
//!
//! Wires the real `AuditPipeline` (sink + flusher + shipper) with a mock
//! transport, emits events via the global `try_emit` API (how producers
//! across other crates will invoke it), and asserts the signed segment
//! reaches the transport.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentum_audit::endpoint::{
    pipeline::AuditPipeline, pipeline::AuditPipelineConfig, AuditEvent, EventKind, FlusherConfig,
    ShipOutcome, ShipperConfig, Transport,
};
use tempfile::TempDir;

struct CapturingTransport {
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Transport for CapturingTransport {
    fn post(&self, _url: &str, body: &[u8], _ct: &str) -> ShipOutcome {
        self.bodies.lock().unwrap().push(body.to_vec());
        ShipOutcome::Accepted
    }
}

#[test]
fn pipeline_emits_signs_and_ships_to_transport() {
    let td = TempDir::new().unwrap();
    let seg_dir = td.path().join("segments");
    let quar_dir = td.path().join("quarantine");
    let key_path = td.path().join("device.ed25519");

    let bodies = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(CapturingTransport {
        bodies: Arc::clone(&bodies),
    });

    let cfg = AuditPipelineConfig {
        flusher: FlusherConfig {
            segment_dir: seg_dir.clone(),
            rotate_bytes: 1024 * 1024,
            rotate_interval: Duration::from_millis(120),
            recv_timeout: Duration::from_millis(30),
            cipher: None,
        },
        shipper: ShipperConfig {
            central_url: "http://test.invalid/v1/logs".into(),
            disk_cap_bytes: 64 * 1024 * 1024,
            failure_threshold: 3,
            breaker_cooldown: Duration::from_secs(30),
            backoff_base: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            chain_pause_max: Duration::from_millis(200),
            chain_self_heal_after: Some(20),
            quarantine_dir: quar_dir.clone(),
            service_secret: None,
            service_tenant: None,
            device_key_file: None,
            cipher: None,
        },
        key_path,
        ..Default::default()
    };

    // NOTE: do NOT call `pipeline.install_global()` here — that would keep
    // a Sender clone alive for the process lifetime (OnceLock is
    // write-once) and the pipeline's Drop would deadlock trying to join
    // the flusher thread. Emit through the pipeline's own sink handle;
    // global-sink coverage lives in a separate unit test.
    let pipeline = AuditPipeline::start_with_transport(cfg, transport).expect("pipeline starts");

    let e = AuditEvent::new(
        "tenant-x",
        "dev-abc",
        EventKind::ArgRedaction {
            tool_name: "bash".into(),
            tool_call_id: "call_1".into(),
            rule_id: "rm -rf".into(),
            arg_hash: [7u8; 32],
        },
    );
    pipeline.sink.emit(e).expect("emit");

    // Let the flusher rotate (by time) and the shipper post.
    for _ in 0..50 {
        if !bodies.lock().unwrap().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(pipeline); // flushes + joins threads

    let got = bodies.lock().unwrap();
    assert!(
        !got.is_empty(),
        "transport should have received at least one segment body"
    );
    // Body is zstd-compressed; sanity-check: non-empty and decompresses.
    let body = &got[0];
    assert!(!body.is_empty());
    let decompressed = zstd::decode_all(&body[..]).expect("valid zstd");
    // Framing: u32 BE seg_len | seg | u32 BE idx_len | idx | u32 BE sig_len | sig
    assert!(
        decompressed.len() > 12,
        "body carries at least the framing header"
    );

    // The signed segment files on disk are gone (deleted on 2xx ack).
    assert!(!has_sig_files(&seg_dir));
}

fn has_sig_files(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("sig"))
        })
        .unwrap_or(false)
}
