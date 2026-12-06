//! Per-row AES-256-GCM encryption helpers for the `actor_pseudonyms`
//! table.
//!
//! ## Layering
//!
//! The existing `KmsProvider` trait in `agentum-identity` resolves a
//! **process root key** (`resolve_root_key() -> [u8; 32]`). That trait
//! is the bootstrap surface; AEAD usage of the key is layered on top.
//!
//! This module is the layer that turns the root key into per-row
//! encrypt/decrypt operations. The MVP-1 stance is "one process root
//! key, sentinel `kms_key_id = "local-aes-gcm"` recorded with every
//! row". True per-tenant DEKs ship later; at that point this module
//! gains a key-resolution step keyed by `tenant_id` rather than
//! pulling the singleton root.
//!
//! ## AEAD properties
//!
//! * Cipher: AES-256-GCM (`aes-gcm` 0.10).
//! * Nonce: 96-bit, **uniformly random per encrypt**, via
//!   [`Aes256Gcm::generate_nonce`] backed by [`OsRng`]. Nonce reuse
//!   under the same key is catastrophic for GCM (forges authentication
//!   tags and leaks XOR of plaintexts); the helper never reuses a
//!   nonce because every call samples a fresh one.
//! * Encoding: raw bytes — `nonce (12 B) || ciphertext || tag (16 B)`.
//!   Unlike `agentum-identity::CredentialEncryptor` (which base64s its
//!   output for VARCHAR columns), this module stays in BYTEA so it
//!   serialises straight into the `encrypted_*` columns.
//! * No AAD at MVP-1 — the row's PK (the pseudonym UUID) is not used as
//!   AAD because the table layout doesn't need column-binding for
//!   cross-row mismatches. A future per-tenant DEK rotation can add AAD
//!   (e.g. `"pseudonym:{pseudonym_id}:{column}"`) when wider context
//!   binding is needed.
//!
//! ## Plaintext hygiene
//!
//! Callers can [`zeroize`] their plaintext buffers before drop. The
//! helpers themselves don't hold plaintext across an `.await`; the
//! `aes-gcm` crate zeros its scratch buffers on drop.

use std::sync::Arc;

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use agentum_core::AgentumError;
use agentum_identity::KmsProvider;
use zeroize::Zeroize;

/// The 12-byte (96-bit) nonce length AES-GCM uses with random nonces.
/// Exposed as a constant so the decrypt path's split point is obvious.
pub const NONCE_LEN: usize = 12;

/// Stored alongside every encrypted row so a future envelope
/// rotation pass knows which root key produced the ciphertext.
///
/// At MVP-1 every row carries `local-aes-gcm` because there is one
/// process-wide root key resolved from `AGENTUM_ENCRYPTION_KEY_HEX`
/// via `LocalKmsProvider`. A future revision replaces this with a real
/// per-tenant key identifier (`"aws-kms:arn:..."`, `"azure-kv:..."`, etc.).
pub const LOCAL_KMS_KEY_ID: &str = "local-aes-gcm";

/// Wraps the resolved root key so per-row encrypt/decrypt is sync.
///
/// `KmsProvider::resolve_root_key()` is async and resolves once at
/// startup (per the trait docs). Holding the resolved bytes in this
/// adapter lets the DAO call [`encrypt_pii`] / [`decrypt_pii`] from
/// sync code while still proving via type that "you went through the
/// KMS layer to get here".
///
/// `key` is held in a `[u8; 32]` and zeroed on drop via the manual
/// `Drop` impl below.
pub struct PiiCipher {
    key: [u8; 32],
}

impl PiiCipher {
    /// Resolve the root key from the KMS provider and bind it into a
    /// reusable cipher handle.
    ///
    /// Called once at process startup. The returned `PiiCipher` is
    /// `Send + Sync` and is intended to be wrapped in `Arc` and shared
    /// across handlers / DAOs.
    pub async fn from_kms(kms: &dyn KmsProvider) -> Result<Self, AgentumError> {
        let key = kms.resolve_root_key().await?;
        Ok(Self { key })
    }

    /// Stable identifier of the key generation used. Stored in the
    /// `actor_pseudonyms.kms_key_id` column. MVP-1 always returns
    /// [`LOCAL_KMS_KEY_ID`]; a future revision derives this from the
    /// tenant's real KMS key ARN / resource name.
    pub fn key_id(&self) -> &'static str {
        LOCAL_KMS_KEY_ID
    }

    /// Encrypt `plaintext` under the resolved root key.
    ///
    /// Output layout: `nonce (12 B) || ciphertext || tag (16 B)`. The
    /// nonce is sampled fresh from `OsRng` on every call.
    ///
    /// The plaintext slice is read but not zeroed by this function —
    /// the caller owns the buffer's lifetime and is responsible for
    /// scrubbing copies it holds (`String::zeroize`, etc.).
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, AgentumError> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| AgentumError::EncryptionError(format!("aes-gcm encrypt: {e}")))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt a ciphertext produced by [`Self::encrypt`].
    ///
    /// Surfaces `EncryptionError` on:
    /// * input shorter than the nonce length (truncated row),
    /// * AEAD tag mismatch (tampered ciphertext or wrong key).
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, AgentumError> {
        if ciphertext.len() < NONCE_LEN {
            return Err(AgentumError::EncryptionError(
                "ciphertext shorter than nonce".into(),
            ));
        }
        let (nonce_bytes, body) = ciphertext.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.key));
        cipher
            .decrypt(nonce, body)
            .map_err(|e| AgentumError::EncryptionError(format!("aes-gcm decrypt: {e}")))
    }
}

impl Drop for PiiCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Module-level convenience: encrypt a UTF-8 string under a borrowed
/// cipher handle. Spec contract: `fn encrypt_pii(kms, plaintext)`.
///
/// Takes `Arc<PiiCipher>` rather than `&dyn KmsProvider` because the
/// async root-key resolution happens once at startup; the per-call
/// shape is sync and key-bound. Wrapping the KMS-derived cipher in
/// `Arc` mirrors the existing crypto pattern in the codebase.
pub fn encrypt_pii(cipher: &PiiCipher, plaintext: &str) -> Result<Vec<u8>, AgentumError> {
    cipher.encrypt(plaintext.as_bytes())
}

/// Decrypt a ciphertext into a UTF-8 string. Spec contract:
/// `fn decrypt_pii(kms, ciphertext)`.
pub fn decrypt_pii(cipher: &PiiCipher, ciphertext: &[u8]) -> Result<String, AgentumError> {
    let bytes = cipher.decrypt(ciphertext)?;
    String::from_utf8(bytes)
        .map_err(|e| AgentumError::EncryptionError(format!("plaintext not utf-8: {e}")))
}

/// Convenience constructor matching the spec text — pass a KMS provider
/// trait object and get back a reusable, sharable cipher handle.
///
/// `KmsProvider` is async-trait-based, so this stays `async`. Callers
/// at startup `await` once and store the resulting `Arc<PiiCipher>` on
/// their state.
pub async fn cipher_from_kms(kms: &dyn KmsProvider) -> Result<Arc<PiiCipher>, AgentumError> {
    Ok(Arc::new(PiiCipher::from_kms(kms).await?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_identity::kms::LocalKmsProvider;

    async fn cipher() -> PiiCipher {
        let hex = hex::encode([0xA5u8; 32]);
        let kms = LocalKmsProvider::new(hex);
        PiiCipher::from_kms(&kms).await.expect("local kms resolves")
    }

    #[tokio::test]
    async fn round_trip_string() {
        let c = cipher().await;
        let ct = encrypt_pii(&c, "auth0|abc123").expect("encrypt ok");
        let pt = decrypt_pii(&c, &ct).expect("decrypt ok");
        assert_eq!(pt, "auth0|abc123");
    }

    #[tokio::test]
    async fn round_trip_empty_string() {
        let c = cipher().await;
        // GCM tolerates empty plaintext — the auth tag still covers
        // the (empty) input. The DAO never stores empty PII (NULL
        // instead) but we belt-and-brace it here.
        let ct = encrypt_pii(&c, "").expect("encrypt empty ok");
        let pt = decrypt_pii(&c, &ct).expect("decrypt empty ok");
        assert_eq!(pt, "");
        // Layout: 12-byte nonce + 0-byte ciphertext + 16-byte tag = 28.
        assert_eq!(ct.len(), NONCE_LEN + 16);
    }

    #[tokio::test]
    async fn nonce_is_unique_per_encrypt() {
        let c = cipher().await;
        // Two encrypts of the same plaintext under the same key must
        // produce different ciphertexts — this is the only externally
        // observable proof that the nonce is being re-sampled.
        let a = encrypt_pii(&c, "same plaintext").expect("a ok");
        let b = encrypt_pii(&c, "same plaintext").expect("b ok");
        assert_ne!(a, b, "nonce reuse detected — catastrophic for GCM");
        // Both still decrypt correctly under the same key.
        assert_eq!(decrypt_pii(&c, &a).unwrap(), "same plaintext");
        assert_eq!(decrypt_pii(&c, &b).unwrap(), "same plaintext");
    }

    #[tokio::test]
    async fn truncated_ciphertext_rejected() {
        let c = cipher().await;
        // Less than 12 bytes can't even contain the nonce.
        let err = c.decrypt(b"short").expect_err("must reject");
        match err {
            AgentumError::EncryptionError(msg) => assert!(msg.contains("shorter than nonce")),
            other => panic!("expected EncryptionError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn tampered_ciphertext_rejected() {
        let c = cipher().await;
        let mut ct = encrypt_pii(&c, "secret").expect("encrypt ok");
        // Flip the last byte of the auth tag.
        let last = ct.len() - 1;
        ct[last] ^= 0xFF;
        let err = decrypt_pii(&c, &ct).expect_err("must reject tampered ciphertext");
        match err {
            AgentumError::EncryptionError(msg) => assert!(msg.contains("aes-gcm decrypt")),
            other => panic!("expected EncryptionError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn wrong_key_rejected() {
        let c1 = cipher().await;
        let kms2 = LocalKmsProvider::new(hex::encode([0x5Au8; 32]));
        let c2 = PiiCipher::from_kms(&kms2).await.expect("k2 ok");
        let ct = encrypt_pii(&c1, "secret").expect("encrypt under k1");
        let err = decrypt_pii(&c2, &ct).expect_err("k2 must not decrypt k1 ciphertext");
        match err {
            AgentumError::EncryptionError(_) => {}
            other => panic!("expected EncryptionError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn key_id_matches_local_sentinel() {
        let c = cipher().await;
        assert_eq!(c.key_id(), LOCAL_KMS_KEY_ID);
        assert_eq!(c.key_id(), "local-aes-gcm");
    }
}
