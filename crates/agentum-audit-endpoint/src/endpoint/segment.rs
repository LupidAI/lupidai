//! Rolling append-only audit segments with incremental blake3 index + signed
//! batch manifest per segment.
//!
//! Layout per segment:
//! - `NNNNNNNN.seg` — newline-delimited JSON events
//! - `NNNNNNNN.idx` — concatenated 32-byte blake3 hashes of each event line
//! - `NNNNNNNN.sig` — JSON: `{seq, prev_root, merkle_root, record_count, first_ts_ns, last_ts_ns, pubkey_hex, signature_hex}`
//!
//! Chain: each segment's `prev_root` equals the previous segment's
//! `merkle_root`. A gap or tamper breaks the chain and is detectable at
//! central. Genesis segment has `prev_root = [0u8; 32]`.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::cipher::{CipherError, SegmentCipher};
use super::event::AuditEvent;
use super::key::SigningKey;

#[derive(Debug, Error)]
pub enum SegmentError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("serialization failed: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("cipher: {0}")]
    Cipher(#[from] CipherError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SegmentManifest {
    pub seq: u64,
    pub prev_root_hex: String,
    pub merkle_root_hex: String,
    pub record_count: u64,
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
    pub pubkey_hex: String,
    pub signature_hex: String,
}

/// Filename of the chain-head sidecar in a segment dir. Records the highest
/// finalized `(seq, merkle_root)` so restart can recover the chain even when
/// every `.sig` has been shipped to central and deleted locally.
const CHAIN_HEAD_FILE: &str = "chain_head.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainHead {
    seq: u64,
    merkle_root_hex: String,
}

/// Atomically write the chain-head sidecar (tempfile + rename).
fn write_chain_head(dir: &Path, seq: u64, merkle_root: &[u8; 32]) -> Result<(), SegmentError> {
    let head = ChainHead {
        seq,
        merkle_root_hex: hex::encode(merkle_root),
    };
    let path = dir.join(CHAIN_HEAD_FILE);
    let tmp = dir.join(format!("{CHAIN_HEAD_FILE}.tmp"));
    let body = serde_json::to_vec_pretty(&head)?;
    fs::write(&tmp, &body).map_err(|e| SegmentError::Io {
        path: tmp.clone(),
        source: e,
    })?;
    fs::rename(&tmp, &path).map_err(|e| SegmentError::Io {
        path: path.clone(),
        source: e,
    })?;
    Ok(())
}

pub struct SegmentWriter {
    dir: PathBuf,
    seq: u64,
    prev_root: [u8; 32],
    open: Option<OpenSegment>,
    /// Optional at-rest cipher. When `Some`, the `.seg` body is
    /// re-encrypted in place at finalize time and the file gains the
    /// `AGSEG\x02 || nonce(12) || ct+tag(16)` wrapper. When `None`, segments
    /// are written as plaintext NDJSON (legacy v1 format) — the central
    /// reader still accepts these during the rolling-window transition.
    cipher: Option<Arc<dyn SegmentCipher>>,
}

struct OpenSegment {
    seq: u64,
    seg_path: PathBuf,
    idx_path: PathBuf,
    sig_path: PathBuf,
    seg: BufWriter<File>,
    idx: BufWriter<File>,
    hashes: Vec<[u8; 32]>,
    bytes_written: u64,
    first_ts_ns: u64,
    last_ts_ns: u64,
}

impl SegmentWriter {
    /// Open a segment writer over `dir`. Resumes from the highest `.seg` seq
    /// found, using its `.sig` (if present) as the prev_root seed.
    pub fn open(dir: &Path) -> Result<Self, SegmentError> {
        Self::open_with_cipher(dir, None)
    }

    /// Open a segment writer with an optional at-rest cipher. See
    /// [`SegmentWriter::cipher`] for the encryption layout.
    pub fn open_with_cipher(
        dir: &Path,
        cipher: Option<Arc<dyn SegmentCipher>>,
    ) -> Result<Self, SegmentError> {
        fs::create_dir_all(dir).map_err(|e| SegmentError::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let (seq, prev_root) = recover_state(dir)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            seq,
            prev_root,
            open: None,
            cipher,
        })
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn current_bytes(&self) -> u64 {
        self.open.as_ref().map(|o| o.bytes_written).unwrap_or(0)
    }

    pub fn current_records(&self) -> u64 {
        self.open
            .as_ref()
            .map(|o| o.hashes.len() as u64)
            .unwrap_or(0)
    }

    /// Append one event; opens a fresh segment if none is open.
    pub fn append(&mut self, event: &AuditEvent) -> Result<(), SegmentError> {
        if self.open.is_none() {
            self.open_next()?;
        }
        let o = self.open.as_mut().unwrap();
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        o.seg.write_all(&line).map_err(|e| SegmentError::Io {
            path: o.seg_path.clone(),
            source: e,
        })?;
        let h = blake3::hash(&line);
        o.idx
            .write_all(h.as_bytes())
            .map_err(|e| SegmentError::Io {
                path: o.idx_path.clone(),
                source: e,
            })?;
        o.hashes.push(*h.as_bytes());
        o.bytes_written += line.len() as u64;
        if o.first_ts_ns == 0 {
            o.first_ts_ns = event.ts_unix_ns;
        }
        o.last_ts_ns = event.ts_unix_ns;
        Ok(())
    }

    /// Finalize the current segment: fsync, compute merkle root, sign,
    /// write `.sig`. Advances prev_root. Returns the manifest + path if
    /// anything was written; returns `Ok(None)` if no open segment.
    pub fn finalize(
        &mut self,
        key: &SigningKey,
    ) -> Result<Option<(SegmentManifest, PathBuf)>, SegmentError> {
        let Some(mut o) = self.open.take() else {
            return Ok(None);
        };
        // Flush and fsync data files.
        o.seg.flush().map_err(|e| SegmentError::Io {
            path: o.seg_path.clone(),
            source: e,
        })?;
        o.idx.flush().map_err(|e| SegmentError::Io {
            path: o.idx_path.clone(),
            source: e,
        })?;
        o.seg.get_ref().sync_all().map_err(|e| SegmentError::Io {
            path: o.seg_path.clone(),
            source: e,
        })?;
        o.idx.get_ref().sync_all().map_err(|e| SegmentError::Io {
            path: o.idx_path.clone(),
            source: e,
        })?;

        let merkle_root = merkle_root(&o.hashes);
        let record_count = o.hashes.len() as u64;

        // Sign (prev_root || merkle_root || seq_be || count_be || first_ts_be || last_ts_be).
        let mut msg = Vec::with_capacity(32 + 32 + 8 * 4);
        msg.extend_from_slice(&self.prev_root);
        msg.extend_from_slice(&merkle_root);
        msg.extend_from_slice(&o.seq.to_be_bytes());
        msg.extend_from_slice(&record_count.to_be_bytes());
        msg.extend_from_slice(&o.first_ts_ns.to_be_bytes());
        msg.extend_from_slice(&o.last_ts_ns.to_be_bytes());
        let sig = key.sign(&msg);

        let manifest = SegmentManifest {
            seq: o.seq,
            prev_root_hex: hex::encode(self.prev_root),
            merkle_root_hex: hex::encode(merkle_root),
            record_count,
            first_ts_ns: o.first_ts_ns,
            last_ts_ns: o.last_ts_ns,
            pubkey_hex: hex::encode(key.verifying_key_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        };

        // If a cipher is configured, transform the .seg body in place.
        // The merkle root + signature above were computed over plaintext
        // leaves; central recovers plaintext via decrypt before re-deriving
        // the merkle root. v1 segments (cipher == None) stay plaintext.
        if let Some(cipher) = self.cipher.as_ref() {
            encrypt_seg_in_place(&o.seg_path, cipher.as_ref())?;
        }

        // Write .sig atomically via tempfile + rename. .sig stays plaintext —
        // central must read the manifest *before* deciding how to read .seg.
        let tmp = o.sig_path.with_extension("sig.tmp");
        let body = serde_json::to_vec_pretty(&manifest)?;
        fs::write(&tmp, &body).map_err(|e| SegmentError::Io {
            path: tmp.clone(),
            source: e,
        })?;
        fs::rename(&tmp, &o.sig_path).map_err(|e| SegmentError::Io {
            path: o.sig_path.clone(),
            source: e,
        })?;

        // Persist a monotonic chain-head sidecar so that restart-after-ship
        // (when every `.sig` may have been shipped + deleted) can still recover
        // the next seq + prev_root instead of falling back to genesis and being
        // rejected by central's pinned `endpoint_chain_state`. Written
        // atomically (tempfile + rename) like the `.sig` above. Best-effort:
        // the `.sig` scan in `recover_state` remains the crash-window fallback.
        write_chain_head(&self.dir, o.seq, &merkle_root)?;

        self.prev_root = merkle_root;
        self.seq = o.seq + 1;
        let path = o.sig_path.clone();
        Ok(Some((manifest, path)))
    }

    fn open_next(&mut self) -> Result<(), SegmentError> {
        let seq = self.seq;
        let base = self.dir.join(format!("{seq:08}"));
        let seg_path = base.with_extension("seg");
        let idx_path = base.with_extension("idx");
        let sig_path = base.with_extension("sig");
        let seg = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&seg_path)
            .map_err(|e| SegmentError::Io {
                path: seg_path.clone(),
                source: e,
            })?;
        let idx = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&idx_path)
            .map_err(|e| SegmentError::Io {
                path: idx_path.clone(),
                source: e,
            })?;
        self.open = Some(OpenSegment {
            seq,
            seg_path,
            idx_path,
            sig_path,
            seg: BufWriter::new(seg),
            idx: BufWriter::new(idx),
            hashes: Vec::new(),
            bytes_written: 0,
            first_ts_ns: 0,
            last_ts_ns: 0,
        });
        Ok(())
    }
}

/// Read `seg_path` (plaintext NDJSON), encrypt it with `cipher`, and
/// atomically replace the file with the v2-magic-prefixed ciphertext. Idempotent
/// only when called once per segment — calling twice would double-wrap.
fn encrypt_seg_in_place(seg_path: &Path, cipher: &dyn SegmentCipher) -> Result<(), SegmentError> {
    let plaintext = fs::read(seg_path).map_err(|e| SegmentError::Io {
        path: seg_path.to_path_buf(),
        source: e,
    })?;
    let wrapped = cipher.encrypt(&plaintext)?;
    let tmp = seg_path.with_extension("seg.tmp");
    fs::write(&tmp, &wrapped).map_err(|e| SegmentError::Io {
        path: tmp.clone(),
        source: e,
    })?;
    fs::rename(&tmp, seg_path).map_err(|e| SegmentError::Io {
        path: seg_path.to_path_buf(),
        source: e,
    })?;
    Ok(())
}

/// Merkle root over leaf hashes. Empty input → all-zeros. Odd level → last
/// node promoted (standard "duplicate-last" is avoided; promotion is simpler
/// and sufficient for tamper-evidence since counts are signed too).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            if chunk.len() == 2 {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&chunk[0]);
                buf[32..].copy_from_slice(&chunk[1]);
                next.push(*blake3::hash(&buf).as_bytes());
            } else {
                next.push(chunk[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// Scan `dir` for finalized segments (`.sig` with a sibling `.seg`) and return
/// `(manifest, sig_path)` pairs sorted by `seq` ascending. Used at pipeline
/// startup to re-enqueue segments stranded on disk by a previous
/// process — without this, finalized-but-unshipped segments sit on disk
/// forever after a crash/restart.
///
/// Returns `Ok(Vec::new())` when `dir` does not exist (first run). Half-finalized
/// segments (a `.sig` with no sibling `.seg`) are skipped: the flusher cleans
/// those up on its own. Files whose extension is not `.sig` are ignored.
pub fn list_existing_segments(dir: &Path) -> Result<Vec<(SegmentManifest, PathBuf)>, SegmentError> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => {
            return Err(SegmentError::Io {
                path: dir.to_path_buf(),
                source: e,
            })
        }
    };
    for entry in rd {
        let entry = entry.map_err(|e| SegmentError::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("sig") {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| SegmentError::Io {
            path: path.clone(),
            source: e,
        })?;
        let manifest: SegmentManifest = serde_json::from_slice(&bytes)?;
        let seg_path = path.with_extension("seg");
        if !seg_path.exists() {
            // Half-finalized: `.sig` rename committed but the on-disk `.seg`
            // is gone (mid-finalize crash, manual cleanup, …). Skip — the
            // shipper would just fail `build_body` and quarantine.
            continue;
        }
        out.push((manifest, path));
    }
    out.sort_by_key(|(m, _)| m.seq);
    Ok(out)
}

/// Scan `dir` for existing segments and determine next seq + prev_root.
fn recover_state(dir: &Path) -> Result<(u64, [u8; 32]), SegmentError> {
    // Prefer the chain-head sidecar: it survives the shipper deleting shipped
    // `.sig`/`.seg` segments, so it keeps the Merkle chain unbroken across a
    // restart even when no segments remain on disk. If absent or unparseable,
    // fall back to the `.sig` scan (backward compat + mid-finalize crash window
    // where the sidecar wasn't written yet).
    if let Some((seq, root)) = read_chain_head(dir) {
        return Ok((seq + 1, root));
    }
    let mut best: Option<(u64, PathBuf)> = None;
    for entry in fs::read_dir(dir).map_err(|e| SegmentError::Io {
        path: dir.to_path_buf(),
        source: e,
    })? {
        let entry = entry.map_err(|e| SegmentError::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("sig") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                if let Ok(seq) = stem.parse::<u64>() {
                    if best.as_ref().is_none_or(|(s, _)| seq > *s) {
                        best = Some((seq, path));
                    }
                }
            }
        }
    }
    match best {
        None => Ok((0, [0u8; 32])),
        Some((seq, sig_path)) => {
            let body = fs::read(&sig_path).map_err(|e| SegmentError::Io {
                path: sig_path.clone(),
                source: e,
            })?;
            let manifest: SegmentManifest = serde_json::from_slice(&body)?;
            let mut root = [0u8; 32];
            let decoded = hex::decode(&manifest.merkle_root_hex).unwrap_or_default();
            if decoded.len() == 32 {
                root.copy_from_slice(&decoded);
            }
            Ok((seq + 1, root))
        }
    }
}

/// Read the chain-head sidecar if present and parseable. Returns the highest
/// finalized `(seq, merkle_root)`. Any read/parse failure (absent file,
/// truncated write, bad hex) returns `None` so the caller falls back to the
/// `.sig` scan — never propagates an error or fabricates a head.
fn read_chain_head(dir: &Path) -> Option<(u64, [u8; 32])> {
    let path = dir.join(CHAIN_HEAD_FILE);
    let body = fs::read(&path).ok()?;
    let head: ChainHead = serde_json::from_slice(&body).ok()?;
    let decoded = hex::decode(&head.merkle_root_hex).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&decoded);
    Some((head.seq, root))
}

#[cfg(test)]
mod tests {
    use super::super::event::{Decision, EventKind};
    use super::*;
    use tempfile::TempDir;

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

    #[test]
    fn empty_merkle_is_zeros() {
        assert_eq!(merkle_root(&[]), [0u8; 32]);
    }

    #[test]
    fn merkle_differs_on_tamper() {
        let a = merkle_root(&[[1u8; 32], [2u8; 32], [3u8; 32]]);
        let b = merkle_root(&[[1u8; 32], [2u8; 32], [9u8; 32]]);
        assert_ne!(a, b);
    }

    #[test]
    fn append_finalize_creates_files_and_verifies() {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("k.ed25519");
        let key = SigningKey::load_or_generate(&key_path).unwrap();
        let seg_dir = dir.path().join("segments");
        let mut w = SegmentWriter::open(&seg_dir).unwrap();
        w.append(&evt(1)).unwrap();
        w.append(&evt(2)).unwrap();
        let (manifest, sig_path) = w.finalize(&key).unwrap().unwrap();
        assert_eq!(manifest.record_count, 2);
        assert!(sig_path.exists());
        // Verify signature recovers.
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&key.verifying_key_bytes()).unwrap();
        let mut msg = Vec::new();
        msg.extend_from_slice(&hex::decode(&manifest.prev_root_hex).unwrap());
        msg.extend_from_slice(&hex::decode(&manifest.merkle_root_hex).unwrap());
        msg.extend_from_slice(&manifest.seq.to_be_bytes());
        msg.extend_from_slice(&manifest.record_count.to_be_bytes());
        msg.extend_from_slice(&manifest.first_ts_ns.to_be_bytes());
        msg.extend_from_slice(&manifest.last_ts_ns.to_be_bytes());
        let sig_bytes: [u8; 64] = hex::decode(&manifest.signature_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        assert!(vk.verify_strict(&msg, &sig).is_ok());
    }

    #[test]
    fn chain_advances_prev_root() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");
        let mut w = SegmentWriter::open(&seg_dir).unwrap();
        w.append(&evt(1)).unwrap();
        let (m1, _) = w.finalize(&key).unwrap().unwrap();
        w.append(&evt(2)).unwrap();
        let (m2, _) = w.finalize(&key).unwrap().unwrap();
        assert_eq!(m1.merkle_root_hex, m2.prev_root_hex);
        assert_eq!(m2.seq, m1.seq + 1);
    }

    #[test]
    fn resumes_from_disk() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");
        {
            let mut w = SegmentWriter::open(&seg_dir).unwrap();
            w.append(&evt(1)).unwrap();
            w.finalize(&key).unwrap();
        }
        let w2 = SegmentWriter::open(&seg_dir).unwrap();
        assert_eq!(w2.seq(), 1); // next seq after segment 0
    }

    #[test]
    fn recovers_head_from_sidecar_after_sig_deleted() {
        // Simulate the shipper deleting shipped `.sig`/`.seg` segments after a
        // central ACK, then a daemon restart. Without the chain_head.json
        // sidecar, recover_state would fall back to genesis (seq=0, zero root)
        // and central would reject the chain. With the sidecar, the next writer
        // resumes at the correct seq + prev_root.
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");
        let expected_root_hex;
        {
            let mut w = SegmentWriter::open(&seg_dir).unwrap();
            w.append(&evt(1)).unwrap();
            let (m0, _) = w.finalize(&key).unwrap().unwrap();
            w.append(&evt(2)).unwrap();
            let (m1, _) = w.finalize(&key).unwrap().unwrap();
            assert_eq!(m1.seq, 1);
            expected_root_hex = m1.merkle_root_hex.clone();
            // m0 is referenced to keep the borrow meaningful.
            assert_eq!(m0.seq, 0);
        }

        // The shipper deletes every shipped segment file (.sig/.seg/.idx),
        // leaving only the chain_head.json sidecar.
        for entry in fs::read_dir(&seg_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().and_then(|s| s.to_str()) == Some(CHAIN_HEAD_FILE) {
                continue;
            }
            fs::remove_file(&path).unwrap();
        }
        // Sanity: no `.sig` remains; sidecar still present.
        assert!(read_chain_head(&seg_dir).is_some());

        // Restart: next writer must resume from the sidecar, not genesis.
        let w2 = SegmentWriter::open(&seg_dir).unwrap();
        assert_eq!(w2.seq(), 2); // seq after the deleted segment 1

        // And the next finalized segment must chain off the recovered root.
        let mut w2 = w2;
        w2.append(&evt(3)).unwrap();
        let (m2, _) = w2.finalize(&key).unwrap().unwrap();
        assert_eq!(m2.seq, 2);
        assert_eq!(m2.prev_root_hex, expected_root_hex);
    }

    #[test]
    fn recover_state_falls_back_to_sig_without_sidecar() {
        // Backward compat: a segment dir written before the sidecar existed
        // (only `.sig`/`.seg`/`.idx`) must still recover via the `.sig` scan.
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");
        {
            let mut w = SegmentWriter::open(&seg_dir).unwrap();
            w.append(&evt(1)).unwrap();
            w.finalize(&key).unwrap();
        }
        // Remove the sidecar to emulate a legacy on-disk layout.
        fs::remove_file(seg_dir.join(CHAIN_HEAD_FILE)).unwrap();
        assert!(read_chain_head(&seg_dir).is_none());

        let w2 = SegmentWriter::open(&seg_dir).unwrap();
        assert_eq!(w2.seq(), 1); // recovered from the surviving .sig
    }

    #[test]
    fn finalize_without_append_is_noop() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let mut w = SegmentWriter::open(&dir.path().join("seg")).unwrap();
        assert!(w.finalize(&key).unwrap().is_none());
    }

    // ----- at-rest segment encryption -----

    use super::super::cipher::{
        is_v2_segment, read_segment_body, AesGcmCipher, SegmentCipher, SEGMENT_MAGIC_V2,
    };

    fn test_cipher() -> Arc<dyn SegmentCipher> {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(13);
        }
        Arc::new(AesGcmCipher::new(k))
    }

    #[test]
    fn v2_magic_round_trips() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");
        let cipher = test_cipher();
        let mut w = SegmentWriter::open_with_cipher(&seg_dir, Some(Arc::clone(&cipher))).unwrap();
        w.append(&evt(1)).unwrap();
        w.append(&evt(2)).unwrap();
        let (manifest, sig_path) = w.finalize(&key).unwrap().unwrap();
        assert_eq!(manifest.record_count, 2);

        // .seg should now begin with the v2 magic prefix.
        let seg_path = sig_path.with_extension("seg");
        let on_disk = fs::read(&seg_path).unwrap();
        assert!(
            is_v2_segment(&on_disk),
            "expected AGSEG\\x02 magic, got {:?}",
            &on_disk[..on_disk.len().min(8)]
        );
        assert_eq!(&on_disk[..6], SEGMENT_MAGIC_V2);

        // Decrypt and confirm we recover plaintext NDJSON whose merkle root
        // matches the manifest.
        let plaintext = read_segment_body(&on_disk, cipher.as_ref()).unwrap();
        let lines: Vec<&[u8]> = plaintext
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lines.len(), 2);
        let mut leaves = Vec::with_capacity(lines.len());
        for l in &lines {
            let mut owned = l.to_vec();
            owned.push(b'\n');
            leaves.push(*blake3::hash(&owned).as_bytes());
        }
        let root = merkle_root(&leaves);
        assert_eq!(hex::encode(root), manifest.merkle_root_hex);
    }

    #[test]
    fn v1_segments_still_readable() {
        // Pre-seed a v1 segment by writing without a cipher, then prove that
        // the read-side helper passes the bytes through untouched and the
        // events parse cleanly. This is the backward-compat path central
        // exercises during the rolling-window transition.
        let dir = TempDir::new().unwrap();
        let key = SigningKey::load_or_generate(&dir.path().join("k")).unwrap();
        let seg_dir = dir.path().join("seg");
        let mut w = SegmentWriter::open(&seg_dir).unwrap(); // v1 path
        w.append(&evt(1)).unwrap();
        w.append(&evt(2)).unwrap();
        let (_manifest, sig_path) = w.finalize(&key).unwrap().unwrap();
        let seg_path = sig_path.with_extension("seg");
        let on_disk = fs::read(&seg_path).unwrap();

        // No magic — first byte should be NDJSON `{`.
        assert!(!is_v2_segment(&on_disk));
        assert_eq!(on_disk.first().copied(), Some(b'{'));

        // read_segment_body passes v1 through regardless of cipher.
        let cipher = test_cipher();
        let body = read_segment_body(&on_disk, cipher.as_ref()).unwrap();
        assert_eq!(body, on_disk);

        // Events parse.
        let parsed: Vec<AuditEvent> = body
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(serde_json::from_slice)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(parsed.len(), 2);
    }
}
