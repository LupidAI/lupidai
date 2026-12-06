//! Dedicated flusher thread.
//!
//! Drains the sink receiver, appends each event to the current segment, and
//! rotates on size or time — whichever hits first. Rotation = finalize
//! (fsync + merkle + sign + `.sig`) then a fresh segment on next append.
//!
//! Runs in a `std::thread` (not a tokio task) because compression/signing is
//! CPU-bound and we don't want to steal a runtime worker from the proxy.

use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flume::{Receiver, RecvTimeoutError};

use super::cipher::SegmentCipher;
use super::event::SharedEvent;
use super::key::SigningKey;
use super::log;
use super::segment::{SegmentManifest, SegmentWriter};

#[derive(Clone)]
pub struct FlusherConfig {
    pub segment_dir: PathBuf,
    /// Rotate when the open segment exceeds this many bytes. Default: 4 MiB.
    pub rotate_bytes: u64,
    /// Rotate after at least this long since first append, even if small.
    pub rotate_interval: Duration,
    /// How long `recv` waits before forcing a flush check.
    pub recv_timeout: Duration,
    /// Optional at-rest cipher. When `Some`, finalized segments are
    /// written as `AGSEG\x02` v2 (AES-256-GCM); when `None`, segments stay
    /// plaintext NDJSON for backward compat (legacy v1 readers + tests).
    pub cipher: Option<Arc<dyn SegmentCipher>>,
}

impl std::fmt::Debug for FlusherConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlusherConfig")
            .field("segment_dir", &self.segment_dir)
            .field("rotate_bytes", &self.rotate_bytes)
            .field("rotate_interval", &self.rotate_interval)
            .field("recv_timeout", &self.recv_timeout)
            .field("cipher", &self.cipher.as_ref().map(|_| "Some(<cipher>)"))
            .finish()
    }
}

impl Default for FlusherConfig {
    fn default() -> Self {
        Self {
            segment_dir: PathBuf::from("/var/lib/agentum/audit/segments"),
            rotate_bytes: 4 * 1024 * 1024,
            rotate_interval: Duration::from_secs(1),
            recv_timeout: Duration::from_millis(250),
            cipher: None,
        }
    }
}

/// Hook invoked once per finalized segment (e.g. enqueue for shipping).
pub type OnFinalize = Arc<dyn Fn(SegmentManifest, PathBuf) + Send + Sync>;

pub struct FlusherHandle {
    join: Option<JoinHandle<()>>,
}

impl FlusherHandle {
    pub fn join(mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for FlusherHandle {
    fn drop(&mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Spawn the flusher thread. It exits when `rx` is disconnected (all
/// `AuditSink` handles dropped).
pub fn spawn(
    rx: Receiver<SharedEvent>,
    key: SigningKey,
    cfg: FlusherConfig,
    on_finalize: Option<OnFinalize>,
) -> std::io::Result<FlusherHandle> {
    let join = thread::Builder::new()
        .name("agentum-audit-flush".to_string())
        .spawn(move || run(rx, key, cfg, on_finalize))?;
    Ok(FlusherHandle { join: Some(join) })
}

fn run(
    rx: Receiver<SharedEvent>,
    key: SigningKey,
    cfg: FlusherConfig,
    on_finalize: Option<OnFinalize>,
) {
    let mut writer = match SegmentWriter::open_with_cipher(&cfg.segment_dir, cfg.cipher.clone()) {
        Ok(w) => w,
        Err(e) => {
            log::log_unexpected("segment_writer_open", &e);
            return;
        }
    };

    let mut first_append_at: Option<Instant> = None;

    loop {
        match rx.recv_timeout(cfg.recv_timeout) {
            Ok(event) => {
                if let Err(e) = writer.append(&event) {
                    log::log_unexpected("segment_append", &e);
                    continue;
                }
                if first_append_at.is_none() {
                    first_append_at = Some(Instant::now());
                }
            }
            Err(RecvTimeoutError::Timeout) => { /* fall through to rotate check */ }
            Err(RecvTimeoutError::Disconnected) => {
                finalize(&mut writer, &key, &on_finalize);
                return;
            }
        }

        let should_rotate = writer.current_bytes() >= cfg.rotate_bytes
            || first_append_at
                .map(|t| t.elapsed() >= cfg.rotate_interval)
                .unwrap_or(false);
        if should_rotate {
            finalize(&mut writer, &key, &on_finalize);
            first_append_at = None;
        }
    }
}

fn finalize(writer: &mut SegmentWriter, key: &SigningKey, on_finalize: &Option<OnFinalize>) {
    match writer.finalize(key) {
        Ok(Some((manifest, path))) => {
            if let Some(cb) = on_finalize {
                cb(manifest, path);
            }
        }
        Ok(None) => {}
        Err(e) => log::log_unexpected("segment_finalize", &e),
    }
}

#[cfg(test)]
mod tests {
    use super::super::event::{AuditEvent, Decision, EventKind};
    use super::super::sink::{AuditSink, AuditSinkConfig};
    use super::*;
    use std::sync::Mutex;
    use tempfile::TempDir;

    fn evt() -> AuditEvent {
        AuditEvent::new(
            "t",
            "d",
            EventKind::DecisionEmitted {
                decision: Decision::Deny,
                matched_policy_ids: vec!["p".into()],
                gate1_ok: true,
                gate2_ok: true,
                gate3_ok: false,
                eval_duration_ns: 1,
                detail: None,
            },
        )
    }

    #[test]
    fn flusher_finalizes_on_shutdown() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");

        let (sink, rx) = AuditSink::new(&AuditSinkConfig::default());
        let seen: Arc<Mutex<Vec<SegmentManifest>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let cb: OnFinalize = Arc::new(move |m, _p| seen_clone.lock().unwrap().push(m));

        let cfg = FlusherConfig {
            segment_dir: seg_dir.clone(),
            rotate_bytes: 1024 * 1024,
            rotate_interval: Duration::from_secs(5),
            recv_timeout: Duration::from_millis(50),
            cipher: None,
        };
        let handle = spawn(rx, key, cfg, Some(cb)).unwrap();
        sink.emit(evt()).unwrap();
        sink.emit(evt()).unwrap();
        drop(sink); // disconnect the channel → flusher drains + finalizes
        handle.join();

        let got = seen.lock().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].record_count, 2);
    }

    #[test]
    fn flusher_rotates_on_time() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");

        let (sink, rx) = AuditSink::new(&AuditSinkConfig::default());
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c2 = Arc::clone(&count);
        let cb: OnFinalize = Arc::new(move |_m, _p| {
            c2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

        let cfg = FlusherConfig {
            segment_dir: seg_dir,
            rotate_bytes: 10 * 1024 * 1024,
            rotate_interval: Duration::from_millis(150),
            recv_timeout: Duration::from_millis(40),
            cipher: None,
        };
        let handle = spawn(rx, key, cfg, Some(cb)).unwrap();
        sink.emit(evt()).unwrap();
        thread::sleep(Duration::from_millis(400));
        drop(sink);
        handle.join();
        assert!(count.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }
}
