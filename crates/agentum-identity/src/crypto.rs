use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};
use agentum_core::AgentumError;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::proxy_token::ProxyTokenClaims;

type HmacSha256 = Hmac<Sha256>;

/// AAD tag binding proxy tokens to their intended context, preventing
/// ciphertext from being reused in a different decryption context.
const PROXY_TOKEN_AAD: &[u8] = b"agentum-proxy-token-v1";

/// Version prefix on new ciphertexts produced by `encrypt_with_aad`. Absence of
/// this prefix indicates a legacy v1 blob that was encrypted
/// without AAD — `decrypt_with_aad` falls through to `decrypt` for those.
pub const CIPHERTEXT_V2_PREFIX: &str = "v2:";

#[derive(Clone)]
pub struct CredentialEncryptor {
    key: Key<Aes256Gcm>,
}

impl CredentialEncryptor {
    pub fn from_hex(hex_str: &str) -> Result<Self, AgentumError> {
        let bytes = hex::decode(hex_str)
            .map_err(|e| AgentumError::EncryptionError(format!("invalid hex key: {e}")))?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AgentumError> {
        if bytes.len() != 32 {
            return Err(AgentumError::EncryptionError(format!(
                "key must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        let key = *Key::<Aes256Gcm>::from_slice(bytes);
        Ok(Self { key })
    }

    /// Generates a random key for dev use.
    pub fn generate() -> (Self, String) {
        let key = Aes256Gcm::generate_key(OsRng);
        let hex = hex::encode(key.as_slice());
        (Self { key }, hex)
    }

    /// Encrypts plaintext and returns base64(nonce || ciphertext).
    ///
    /// Retained for backwards compatibility with legacy ciphertexts
    /// stored in DB. New call sites should use `encrypt_with_aad` which binds
    /// the ciphertext to a context string so column-swapped blobs fail to
    /// decrypt instead of silently returning the wrong plaintext.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, AgentumError> {
        let cipher = Aes256Gcm::new(&self.key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| AgentumError::EncryptionError(e.to_string()))?;
        let mut combined = nonce.to_vec();
        combined.extend_from_slice(&ciphertext);
        Ok(STANDARD.encode(&combined))
    }

    /// Decrypts base64(nonce || ciphertext) and returns plaintext bytes.
    pub fn decrypt(&self, encoded: &str) -> Result<Vec<u8>, AgentumError> {
        let combined = STANDARD
            .decode(encoded)
            .map_err(|e| AgentumError::EncryptionError(format!("base64 decode: {e}")))?;
        if combined.len() < 12 {
            return Err(AgentumError::EncryptionError("ciphertext too short".into()));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);
        let cipher = Aes256Gcm::new(&self.key);
        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| AgentumError::EncryptionError(format!("decryption failed: {e}")))
    }

    /// Encrypts plaintext with context-bound AAD and returns
    /// `v2:base64(nonce || ciphertext)`.
    ///
    /// The AAD is authenticated but not stored in the ciphertext: the caller
    /// MUST supply the identical bytes at `decrypt_with_aad` time. Column
    /// swaps in the database (e.g. `api_key_enc` value moved into
    /// `oauth_client_secret_enc`) surface as decryption failures rather than
    /// silent cross-column leakage.
    ///
    /// AAD convention: `"{entity}:{id}:{column}"`, e.g.
    /// `"mcp_server:abc-123:api_key"` or `"agent:def-456:private_key"`.
    pub fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<String, AgentumError> {
        let cipher = Aes256Gcm::new(&self.key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let ciphertext = cipher
            .encrypt(&nonce, payload)
            .map_err(|e| AgentumError::EncryptionError(e.to_string()))?;
        let mut combined = nonce.to_vec();
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{}{}",
            CIPHERTEXT_V2_PREFIX,
            STANDARD.encode(&combined)
        ))
    }

    /// Decrypts a ciphertext produced by either `encrypt_with_aad` (v2) or the
    /// legacy `encrypt` (v1) method. Dispatches on the `v2:` prefix.
    ///
    /// For v2 blobs the supplied AAD must match exactly; mismatch surfaces as
    /// `EncryptionError("decryption failed: ...")`. For v1 blobs the AAD is
    /// ignored — callers that have completed the rekey migration
    /// should never encounter v1 and can treat any successful v1 decrypt as a
    /// signal to re-encrypt the row.
    pub fn decrypt_with_aad(&self, encoded: &str, aad: &[u8]) -> Result<Vec<u8>, AgentumError> {
        let Some(body) = encoded.strip_prefix(CIPHERTEXT_V2_PREFIX) else {
            return self.decrypt(encoded);
        };
        let combined = STANDARD
            .decode(body)
            .map_err(|e| AgentumError::EncryptionError(format!("base64 decode: {e}")))?;
        if combined.len() < 12 {
            return Err(AgentumError::EncryptionError("ciphertext too short".into()));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);
        let cipher = Aes256Gcm::new(&self.key);
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        cipher
            .decrypt(nonce, payload)
            .map_err(|e| AgentumError::EncryptionError(format!("decryption failed: {e}")))
    }

    /// Returns true if `encoded` is a v2 (AAD-bound) ciphertext.
    /// Callers use this to decide whether a row still needs the rekey
    /// migration pass.
    pub fn is_v2_ciphertext(encoded: &str) -> bool {
        encoded.starts_with(CIPHERTEXT_V2_PREFIX)
    }

    /// HMAC-SHA256(root_key, info) — derives a stable 32-byte sub-key for
    /// purposes that need a secret-derived seed but not full authenticated
    /// encryption (e.g. the audit pipeline bootstrap salt). The root AES key
    /// stays private; callers only see the derived bytes.
    ///
    /// Rotating the root key rotates every derived sub-key — callers must
    /// tolerate that (the audit bootstrap salt does; it's only consulted on
    /// DB outage and the authoritative per-tenant salts live in PG).
    pub fn derive_purpose_key(&self, info: &[u8]) -> [u8; 32] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.key.as_slice())
            .expect("HMAC accepts any key length");
        mac.update(info);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Serialize `ProxyTokenClaims` to CBOR, encrypt with AES-256-GCM using AAD,
    /// and return `base64url(nonce || ciphertext)` (URL-safe, no padding).
    pub fn proxy_token_encrypt(&self, claims: &ProxyTokenClaims) -> Result<String, AgentumError> {
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(claims, &mut cbor_bytes)
            .map_err(|e| AgentumError::EncryptionError(format!("CBOR encode: {e}")))?;

        let cipher = Aes256Gcm::new(&self.key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let payload = Payload {
            msg: &cbor_bytes,
            aad: PROXY_TOKEN_AAD,
        };
        let ciphertext = cipher
            .encrypt(&nonce, payload)
            .map_err(|e| AgentumError::EncryptionError(e.to_string()))?;

        let mut combined = nonce.to_vec();
        combined.extend_from_slice(&ciphertext);
        Ok(URL_SAFE_NO_PAD.encode(&combined))
    }

    /// Decrypt a base64url proxy_token and deserialize CBOR into `ProxyTokenClaims`.
    pub fn proxy_token_decrypt(&self, token: &str) -> Result<ProxyTokenClaims, AgentumError> {
        let combined = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|e| AgentumError::EncryptionError(format!("base64url decode: {e}")))?;
        if combined.len() < 12 {
            return Err(AgentumError::EncryptionError(
                "proxy token too short".into(),
            ));
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);
        let cipher = Aes256Gcm::new(&self.key);
        let payload = Payload {
            msg: ciphertext,
            aad: PROXY_TOKEN_AAD,
        };
        let plaintext = cipher
            .decrypt(nonce, payload)
            .map_err(|e| AgentumError::EncryptionError(format!("proxy token decrypt: {e}")))?;

        ciborium::from_reader(plaintext.as_slice())
            .map_err(|e| AgentumError::EncryptionError(format!("CBOR decode: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn roundtrip() {
        let (enc, _) = CredentialEncryptor::generate();
        let plaintext = b"super secret private key bytes 12345";
        let encrypted = enc.encrypt(plaintext).unwrap();
        let decrypted = enc.decrypt(&encrypted).unwrap();
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn from_hex_wrong_length() {
        assert!(CredentialEncryptor::from_hex("deadbeef").is_err());
    }

    fn sample_claims(expires_at: i64) -> ProxyTokenClaims {
        ProxyTokenClaims {
            agent_id: Uuid::new_v4(),
            tenant_id: "tenant-abc".to_string(),
            session_id: Uuid::new_v4(),
            issued_at: Utc::now().timestamp(),
            expires_at,
        }
    }

    #[test]
    fn proxy_token_roundtrip() {
        let (enc, _) = CredentialEncryptor::generate();
        let claims = sample_claims(Utc::now().timestamp() + 3600);

        let token = enc.proxy_token_encrypt(&claims).unwrap();
        let decoded = enc.proxy_token_decrypt(&token).unwrap();

        assert_eq!(claims, decoded);
        assert!(!decoded.is_expired());
    }

    #[test]
    fn proxy_token_expired() {
        let (enc, _) = CredentialEncryptor::generate();
        let claims = sample_claims(Utc::now().timestamp() - 60);

        let token = enc.proxy_token_encrypt(&claims).unwrap();
        let decoded = enc.proxy_token_decrypt(&token).unwrap();

        assert_eq!(claims, decoded);
        assert!(decoded.is_expired());
    }

    #[test]
    fn proxy_token_tampered() {
        let (enc, _) = CredentialEncryptor::generate();
        let claims = sample_claims(Utc::now().timestamp() + 3600);
        let token = enc.proxy_token_encrypt(&claims).unwrap();

        // Flip a bit in the middle of the token
        let mut bytes = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        let tampered = URL_SAFE_NO_PAD.encode(&bytes);

        assert!(enc.proxy_token_decrypt(&tampered).is_err());
    }

    #[test]
    fn proxy_token_wrong_key() {
        let (enc1, _) = CredentialEncryptor::generate();
        let (enc2, _) = CredentialEncryptor::generate();
        let claims = sample_claims(Utc::now().timestamp() + 3600);

        let token = enc1.proxy_token_encrypt(&claims).unwrap();
        assert!(enc2.proxy_token_decrypt(&token).is_err());
    }

    #[test]
    fn aad_roundtrip() {
        let (enc, _) = CredentialEncryptor::generate();
        let pt = b"api key bytes";
        let aad = b"mcp_server:abc:api_key";
        let ct = enc.encrypt_with_aad(pt, aad).unwrap();
        assert!(ct.starts_with(CIPHERTEXT_V2_PREFIX));
        assert_eq!(enc.decrypt_with_aad(&ct, aad).unwrap(), pt);
    }

    #[test]
    fn aad_mismatch_fails() {
        let (enc, _) = CredentialEncryptor::generate();
        let ct = enc
            .encrypt_with_aad(b"secret", b"mcp_server:abc:api_key")
            .unwrap();
        assert!(enc
            .decrypt_with_aad(&ct, b"mcp_server:abc:oauth_client_secret")
            .is_err());
        assert!(enc
            .decrypt_with_aad(&ct, b"mcp_server:xyz:api_key")
            .is_err());
        assert!(enc.decrypt_with_aad(&ct, b"").is_err());
    }

    #[test]
    fn column_swap_detected_under_aad() {
        // Two ciphertexts encrypted under distinct column-bound AADs cannot
        // be used in each other's slots.
        let (enc, _) = CredentialEncryptor::generate();
        let api_key_ct = enc
            .encrypt_with_aad(b"api-key-plaintext", b"mcp_server:srv-1:api_key")
            .unwrap();
        let oauth_secret_ct = enc
            .encrypt_with_aad(
                b"oauth-secret-plaintext",
                b"mcp_server:srv-1:oauth_client_secret",
            )
            .unwrap();

        // Attacker swaps: write api_key_ct into the oauth_client_secret column.
        assert!(enc
            .decrypt_with_aad(&api_key_ct, b"mcp_server:srv-1:oauth_client_secret")
            .is_err());
        assert!(enc
            .decrypt_with_aad(&oauth_secret_ct, b"mcp_server:srv-1:api_key")
            .is_err());

        // Sanity: correct AAD still decrypts.
        assert_eq!(
            enc.decrypt_with_aad(&api_key_ct, b"mcp_server:srv-1:api_key")
                .unwrap(),
            b"api-key-plaintext"
        );
    }

    #[test]
    fn legacy_v1_blob_decrypts_via_decrypt_with_aad() {
        // Backwards compat: legacy rows (no prefix, no AAD) still open when
        // callers route through decrypt_with_aad during the rekey migration.
        let (enc, _) = CredentialEncryptor::generate();
        let v1 = enc.encrypt(b"legacy value").unwrap();
        assert!(!v1.starts_with(CIPHERTEXT_V2_PREFIX));
        assert_eq!(
            enc.decrypt_with_aad(&v1, b"ignored-for-v1-blobs").unwrap(),
            b"legacy value"
        );
        assert!(!CredentialEncryptor::is_v2_ciphertext(&v1));
    }

    #[test]
    fn v2_prefix_is_detected() {
        let (enc, _) = CredentialEncryptor::generate();
        let v2 = enc.encrypt_with_aad(b"x", b"a").unwrap();
        assert!(CredentialEncryptor::is_v2_ciphertext(&v2));
    }

    #[test]
    fn from_bytes_rejects_wrong_length() {
        assert!(CredentialEncryptor::from_bytes(&[0u8; 16]).is_err());
        assert!(CredentialEncryptor::from_bytes(&[0u8; 32]).is_ok());
    }
}
