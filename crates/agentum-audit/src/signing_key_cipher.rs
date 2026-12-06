//! Envelope cipher for the persisted audit-integrity SIGNING keys (M1-D).
//!
//! Until M1-D, `DbIntegritySigner` held each tenant's Ed25519 PRIVATE key in
//! memory only and re-minted a fresh key on every process restart. Option B
//! (design doc Q3) persists the private SEED so a key is minted ONCE and reused
//! across restarts — but the DB is DBA-writable, so the seed is stored ONLY
//! envelope-encrypted (base64 of `nonce || AES-256-GCM ciphertext`) under a
//! non-DB **KEK** (Key Encryption Key). The ciphertext is worthless to a DBA
//! without the KEK; the trust root reduces to KEK custody — the same boundary
//! as the M1 anchor key.
//!
//! # Custody trade-off (documented; NOT edited into `.env.example`)
//!
//! The KEK is resolved Vault-if-configured-else-env (`state.rs`). The env path
//! (`AGENTUM_AUDIT_SIGNING_KEK`, 32-byte hex) is WEAKER custody than a
//! Vault-Transit-native key that never leaves the vault: the env KEK is
//! readable by anyone with the process environment / a memory dump, so it
//! collapses to app-process security. Vault-Transit-native sealing (the KEK
//! never materialises in the API process) is a STRONGER future posture but
//! needs a Vault write/transit surface `agentum-vault` does not yet expose.
//! The env/Vault-resolved-KEK + local AES-GCM here is the v1 that works on every
//! deploy shape (static / AWS / Azure / GCP / HashiCorp).
//!
//! # Fail-closed
//!
//! Every seal/open path returns a [`SigningKeyCipherError`] on failure — no
//! `unwrap`/`expect`/`panic`. A wrong KEK or a corrupted envelope surfaces as a
//! decrypt error so the caller fails CLOSED (surfaces the error) rather than
//! silently minting a fresh key that would orphan the anchored history.

use aes_gcm::{
    aead::{Aead, OsRng, Payload},
    AeadCore, Aes256Gcm, Key, KeyInit, Nonce,
};
use base64::Engine as _;

/// Fixed AAD binding sealed seeds to this domain + version. A blob sealed for
/// any other purpose (or a future `-v2`) will not decrypt here.
const SIGNING_KEY_AAD: &[u8] = b"agentum-audit-signing-key-v1";

/// AES-256-GCM nonce length (96 bits).
const NONCE_LEN: usize = 12;

/// Fail-closed errors from the signing-key envelope cipher. Every crypto or
/// parse failure surfaces here (never `unwrap`/`panic`) so callers treat them as
/// "reject" — the security posture is deny-on-error.
#[derive(Debug, thiserror::Error)]
pub enum SigningKeyCipherError {
    #[error("signing-key KEK: {0}")]
    Kek(String),
    #[error("signing-key seal failed")]
    Seal,
    #[error("signing-key open failed (wrong KEK or corrupt envelope)")]
    Open,
    #[error("signing-key envelope: {0}")]
    Envelope(String),
}

/// AES-256-GCM envelope cipher over a 32-byte Ed25519 private seed, keyed by a
/// non-DB 32-byte KEK. Cloneable so the signer can hold an `Option<_>` and share
/// it across the DashMap-cached tenants.
#[derive(Clone)]
pub struct SigningKekCipher {
    cipher: Aes256Gcm,
}

impl SigningKekCipher {
    /// Build from a 32-byte KEK. The KEK is resolved from a non-DB source
    /// (Vault or env) at boot — see `agentum-api` `state.rs`.
    pub fn new(kek: [u8; 32]) -> Self {
        let key = Key::<Aes256Gcm>::from_slice(&kek);
        Self {
            cipher: Aes256Gcm::new(key),
        }
    }

    /// Parse a 32-byte KEK supplied as a 64-char hex string. Fail-closed: any
    /// non-hex / wrong-length input surfaces as [`SigningKeyCipherError::Kek`].
    pub fn from_hex(hex_kek: &str) -> Result<Self, SigningKeyCipherError> {
        let bytes = hex::decode(hex_kek.trim())
            .map_err(|e| SigningKeyCipherError::Kek(format!("hex decode: {e}")))?;
        let kek: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            SigningKeyCipherError::Kek(format!("expected 32-byte KEK, got {} bytes", v.len()))
        })?;
        Ok(Self::new(kek))
    }

    /// Seal a 32-byte Ed25519 private seed → base64 of `nonce || ciphertext`.
    /// A fresh random 96-bit nonce is drawn per call.
    pub fn seal(&self, seed: &[u8; 32]) -> Result<String, SigningKeyCipherError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: seed.as_slice(),
                    aad: SIGNING_KEY_AAD,
                },
            )
            .map_err(|_| SigningKeyCipherError::Seal)?;
        let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len());
        blob.extend_from_slice(nonce.as_slice());
        blob.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::STANDARD.encode(&blob))
    }

    /// Open a base64 `nonce || ciphertext` envelope → the 32-byte Ed25519 seed.
    /// A wrong KEK, corrupted blob, or wrong AAD fails the AEAD tag check and
    /// surfaces as [`SigningKeyCipherError::Open`] (fail-closed).
    pub fn open(&self, b64: &str) -> Result<[u8; 32], SigningKeyCipherError> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| SigningKeyCipherError::Envelope(format!("base64 decode: {e}")))?;
        if blob.len() < NONCE_LEN {
            return Err(SigningKeyCipherError::Envelope(format!(
                "blob too short: {} bytes, need at least {NONCE_LEN} (nonce)",
                blob.len()
            )));
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: SIGNING_KEY_AAD,
                },
            )
            .map_err(|_| SigningKeyCipherError::Open)?;
        let seed: [u8; 32] = plaintext.try_into().map_err(|v: Vec<u8>| {
            SigningKeyCipherError::Envelope(format!(
                "decrypted seed is {} bytes, expected 32",
                v.len()
            ))
        })?;
        Ok(seed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // (e) round-trip seal/open under the same KEK.
    #[test]
    fn seal_open_roundtrip() {
        let cipher = SigningKekCipher::new([7u8; 32]);
        let seed = [42u8; 32];
        let sealed = cipher.seal(&seed).unwrap();
        let opened = cipher.open(&sealed).unwrap();
        assert_eq!(opened, seed);
    }

    // Each seal draws a fresh nonce → distinct ciphertext for the same seed.
    #[test]
    fn seal_uses_fresh_nonce() {
        let cipher = SigningKekCipher::new([1u8; 32]);
        let seed = [9u8; 32];
        let a = cipher.seal(&seed).unwrap();
        let b = cipher.seal(&seed).unwrap();
        assert_ne!(
            a, b,
            "two seals of the same seed must differ (random nonce)"
        );
        assert_eq!(cipher.open(&a).unwrap(), seed);
        assert_eq!(cipher.open(&b).unwrap(), seed);
    }

    // (c) wrong KEK → open fails-closed (AEAD tag mismatch).
    #[test]
    fn wrong_kek_fails_closed() {
        let good = SigningKekCipher::new([3u8; 32]);
        let bad = SigningKekCipher::new([4u8; 32]);
        let seed = [11u8; 32];
        let sealed = good.seal(&seed).unwrap();
        assert!(matches!(
            bad.open(&sealed),
            Err(SigningKeyCipherError::Open)
        ));
    }

    #[test]
    fn from_hex_roundtrip() {
        let kek = [5u8; 32];
        let hex_kek = hex::encode(kek);
        let cipher = SigningKekCipher::from_hex(&hex_kek).unwrap();
        let seed = [8u8; 32];
        assert_eq!(cipher.open(&cipher.seal(&seed).unwrap()).unwrap(), seed);
    }

    #[test]
    fn from_hex_rejects_wrong_length() {
        assert!(matches!(
            SigningKekCipher::from_hex("abcd"),
            Err(SigningKeyCipherError::Kek(_))
        ));
        assert!(matches!(
            SigningKekCipher::from_hex("nothex-nothex"),
            Err(SigningKeyCipherError::Kek(_))
        ));
    }

    #[test]
    fn open_rejects_short_blob() {
        let cipher = SigningKekCipher::new([2u8; 32]);
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 4]);
        assert!(matches!(
            cipher.open(&short),
            Err(SigningKeyCipherError::Envelope(_))
        ));
    }

    #[test]
    fn open_rejects_garbage_base64() {
        let cipher = SigningKekCipher::new([2u8; 32]);
        assert!(matches!(
            cipher.open("!!!not-base64!!!"),
            Err(SigningKeyCipherError::Envelope(_))
        ));
    }
}
