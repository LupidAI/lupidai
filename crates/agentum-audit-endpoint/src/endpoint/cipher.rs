//! At-rest encryption for endpoint audit segments.
//!
//! A `SegmentCipher` is invoked at segment-finalize time to wrap the body
//! block (the NDJSON `.seg` payload) in AES-256-GCM. The on-disk wire format
//! for an encrypted segment body is:
//!
//! ```text
//! AGSEG\x02 || nonce(12) || ciphertext || tag(16)
//! ```
//!
//! The 16-byte AEAD tag is appended to the ciphertext by the `aes-gcm`
//! crate's `encrypt`/`decrypt` calls — so on disk the layout is literally
//! `magic(6) || nonce(12) || aes_gcm_output(N+16)`. v1 segments (no magic
//! prefix) remain readable: the reader branches on magic and treats the
//! body as plaintext NDJSON if `AGSEG\x02` is absent.
//!
//! The cipher is intentionally separate from the writer so that TPM-sealed /
//! Secure-Enclave / DPAPI-sealed implementations of `SegmentCipher` can drop
//! in without touching `segment.rs` or the flusher.
//!
//! ## Magic-byte rollback note
//!
//! An attacker with disk access could attempt to write a v1-shaped (no
//! magic) segment to bypass decryption. Defense-in-depth lives outside this
//! module: the segment manifest signs `(seq, prev_root, merkle_root, ...)`
//! over the *plaintext* leaves, and central is expected to track a
//! per-device "v2 required after seq N" watermark once the first v2 segment
//! lands. This module's job is just the AEAD primitives.

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    AeadCore, Aes256Gcm, Key, Nonce,
};
use thiserror::Error;

/// Six-byte magic prefix for an AES-256-GCM-wrapped segment body.
pub const SEGMENT_MAGIC_V2: &[u8; 6] = b"AGSEG\x02";

/// AES-GCM nonce length (per RFC 5116 §5.2 / the `aes-gcm` crate default).
pub const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum CipherError {
    #[error("encryption failed (aead)")]
    Encrypt,
    #[error("decryption failed (tag mismatch or truncated ciphertext)")]
    Decrypt,
    #[error("invalid magic: expected AGSEG\\x02, got {0:?}")]
    InvalidMagic([u8; 6]),
    #[error("ciphertext too short: need at least magic+nonce ({need}) bytes, got {got}")]
    TooShort { need: usize, got: usize },
    #[error("invalid key length: expected 32 bytes, got {0}")]
    InvalidKeyLen(usize),
}

/// Trait so TPM-sealed / Secure-Enclave / DPAPI variants can swap in
/// without touching the writer or flusher. Implementations are expected to
/// be `Send + Sync` because the flusher thread holds them across iterations.
pub trait SegmentCipher: Send + Sync {
    /// Wrap `plaintext` in `AGSEG\x02 || nonce(12) || ciphertext+tag(16)`.
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CipherError>;

    /// Verify the magic and return the decrypted plaintext. Returns
    /// [`CipherError::InvalidMagic`] if the input is not a v2 segment — the
    /// caller is responsible for routing v1 (plaintext) segments around
    /// this trait.
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CipherError>;
}

/// AES-256-GCM cipher with a per-device data-encryption key. The key is
/// expected to be unwrapped by the caller (e.g. `agentum-shield`'s
/// `key_sealing` module) at startup and held in process memory for the
/// daemon's lifetime.
pub struct AesGcmCipher {
    cipher: Aes256Gcm,
}

impl AesGcmCipher {
    /// Build from raw 32-byte key material. The cipher takes a copy.
    pub fn new(key: [u8; 32]) -> Self {
        let key = Key::<Aes256Gcm>::from_slice(&key);
        Self {
            cipher: Aes256Gcm::new(key),
        }
    }

    /// Build from a slice; errors if the slice is not exactly 32 bytes.
    pub fn from_slice(key: &[u8]) -> Result<Self, CipherError> {
        if key.len() != 32 {
            return Err(CipherError::InvalidKeyLen(key.len()));
        }
        let mut buf = [0u8; 32];
        buf.copy_from_slice(key);
        Ok(Self::new(buf))
    }
}

impl SegmentCipher for AesGcmCipher {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CipherError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = self
            .cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| CipherError::Encrypt)?;
        let mut out = Vec::with_capacity(SEGMENT_MAGIC_V2.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(SEGMENT_MAGIC_V2);
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CipherError> {
        let need = SEGMENT_MAGIC_V2.len() + NONCE_LEN;
        if ciphertext.len() < need {
            return Err(CipherError::TooShort {
                need,
                got: ciphertext.len(),
            });
        }
        let mut magic = [0u8; 6];
        magic.copy_from_slice(&ciphertext[..6]);
        if &magic != SEGMENT_MAGIC_V2 {
            return Err(CipherError::InvalidMagic(magic));
        }
        let nonce = Nonce::from_slice(&ciphertext[6..6 + NONCE_LEN]);
        let body = &ciphertext[6 + NONCE_LEN..];
        self.cipher
            .decrypt(nonce, body)
            .map_err(|_| CipherError::Decrypt)
    }
}

/// Returns true if `bytes` starts with the v2 magic. v1 segments (plaintext
/// NDJSON) do not — they begin with `{` for the first event.
pub fn is_v2_segment(bytes: &[u8]) -> bool {
    bytes.len() >= SEGMENT_MAGIC_V2.len() && &bytes[..SEGMENT_MAGIC_V2.len()] == SEGMENT_MAGIC_V2
}

/// Reader-side helper: branch on magic. v1 segments pass through unchanged;
/// v2 segments are decrypted with `cipher`. Used by central ingest.
pub fn read_segment_body<C: SegmentCipher + ?Sized>(
    body: &[u8],
    cipher: &C,
) -> Result<Vec<u8>, CipherError> {
    if is_v2_segment(body) {
        cipher.decrypt(body)
    } else {
        Ok(body.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key32(seed: u8) -> [u8; 32] {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        k
    }

    #[test]
    fn aes_gcm_roundtrip() {
        let cipher = AesGcmCipher::new(key32(0x42));
        let plaintext = b"{\"event\":\"hello\"}\n{\"event\":\"world\"}\n";
        let ct = cipher.encrypt(plaintext).unwrap();
        assert_eq!(&ct[..6], SEGMENT_MAGIC_V2);
        assert!(ct.len() > plaintext.len() + 6 + NONCE_LEN);
        let pt = cipher.decrypt(&ct).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn aes_gcm_random_payload_roundtrip() {
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        let mut payload = vec![0u8; 4096];
        rng.fill_bytes(&mut payload);
        let cipher = AesGcmCipher::new(key32(0x07));
        let ct = cipher.encrypt(&payload).unwrap();
        let pt = cipher.decrypt(&ct).unwrap();
        assert_eq!(pt, payload);
    }

    #[test]
    fn tag_mismatch_errors() {
        let cipher = AesGcmCipher::new(key32(1));
        let mut ct = cipher.encrypt(b"payload").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0xff;
        assert!(matches!(cipher.decrypt(&ct), Err(CipherError::Decrypt)));
    }

    #[test]
    fn wrong_key_errors() {
        let a = AesGcmCipher::new(key32(1));
        let b = AesGcmCipher::new(key32(2));
        let ct = a.encrypt(b"payload").unwrap();
        assert!(matches!(b.decrypt(&ct), Err(CipherError::Decrypt)));
    }

    #[test]
    fn invalid_magic_errors() {
        let cipher = AesGcmCipher::new(key32(1));
        let mut ct = cipher.encrypt(b"payload").unwrap();
        ct[0] = b'X';
        assert!(matches!(
            cipher.decrypt(&ct),
            Err(CipherError::InvalidMagic(_))
        ));
    }

    #[test]
    fn too_short_errors() {
        let cipher = AesGcmCipher::new(key32(1));
        assert!(matches!(
            cipher.decrypt(b"AGSEG\x02"),
            Err(CipherError::TooShort { .. })
        ));
    }

    #[test]
    fn from_slice_rejects_wrong_len() {
        assert!(matches!(
            AesGcmCipher::from_slice(&[0u8; 16]),
            Err(CipherError::InvalidKeyLen(16))
        ));
        assert!(AesGcmCipher::from_slice(&[0u8; 32]).is_ok());
    }

    #[test]
    fn is_v2_recognizes_magic() {
        assert!(is_v2_segment(b"AGSEG\x02rest"));
        assert!(!is_v2_segment(b"{\"event\":\"x\"}"));
        assert!(!is_v2_segment(b""));
        assert!(!is_v2_segment(b"AGSEG\x01"));
    }

    #[test]
    fn read_segment_body_passes_v1_through() {
        let cipher = AesGcmCipher::new(key32(1));
        let v1 = b"{\"event\":\"a\"}\n{\"event\":\"b\"}\n";
        let out = read_segment_body(v1.as_ref(), &cipher).unwrap();
        assert_eq!(&out[..], v1);
    }

    #[test]
    fn read_segment_body_decrypts_v2() {
        let cipher = AesGcmCipher::new(key32(9));
        let v1 = b"{\"event\":\"a\"}\n";
        let v2 = cipher.encrypt(v1).unwrap();
        let out = read_segment_body(&v2, &cipher).unwrap();
        assert_eq!(&out[..], v1);
    }
}
