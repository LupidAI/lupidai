//! Batch Ed25519 JWT verification using `ed25519_dalek::verify_batch`.
//!
//! # When to use
//!
//! The single-token path in `JwtVerifier::verify` already has:
//! - Moka singleflight: only one EdDSA run per JTI under concurrent burst
//! - 10-min claim cache: repeated tokens cost ~200 ns (one atomic increment)
//!
//! This module targets the remaining hot case: **burst startup** — N agents
//! connecting simultaneously with distinct, never-before-seen JTIs.  Batch
//! verification reduces the scalar multiplication count from `2N` (individual)
//! to `~1.5N` (batch), yielding ~25 % fewer field operations at batch sizes ≥ 4.
//!
//! # API contract
//!
//! `verify_batch` is a pure, stateless function.  It does **not** touch the
//! `JwtVerifier` cache or blocklist; callers must perform those checks before
//! and after calling this function.

use base64_simd;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use agentum_core::AgentumError;

/// Minimum batch size to justify the multi-scalar multiplication overhead.
const MIN_BATCH_SIZE: usize = 4;

/// Outcome for a single JWT within a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchVerifyOutcome {
    /// Signature is valid.
    Valid,
    /// Signature invalid or JWT malformed.
    Invalid,
}

/// Batch-verify N JWT Ed25519 signatures in one multi-scalar multiplication pass.
///
/// Returns a `Vec<BatchVerifyOutcome>` parallel to `tokens`/`verifying_keys`.
/// If the batch call rejects (at least one bad signature), falls back to
/// individual verification to identify which tokens failed.
///
/// For batches smaller than `MIN_BATCH_SIZE`, individual verification is used
/// directly — the batch overhead is not worth it for tiny inputs.
///
/// # Arguments
/// * `tokens`        – raw JWT strings (`header_b64.payload_b64.sig_b64`)
/// * `verifying_keys` – one `VerifyingKey` per token (parallel index)
///
/// # Panics
/// Panics if `tokens.len() != verifying_keys.len()`.
pub fn verify_batch(tokens: &[&str], verifying_keys: &[VerifyingKey]) -> Vec<BatchVerifyOutcome> {
    assert_eq!(
        tokens.len(),
        verifying_keys.len(),
        "tokens and verifying_keys must be the same length"
    );

    let n = tokens.len();
    if n == 0 {
        return vec![];
    }

    // Parse each JWT into (message_bytes, Signature).  A parse failure is
    // recorded so the slot is skipped in batch and marked Invalid in output.
    let mut messages: Vec<Vec<u8>> = Vec::with_capacity(n);
    let mut signatures: Vec<Signature> = Vec::with_capacity(n);
    let mut parse_errors: Vec<bool> = vec![false; n];

    for (i, &token) in tokens.iter().enumerate() {
        match parse_jwt_parts(token) {
            Ok((msg, sig)) => {
                messages.push(msg);
                signatures.push(sig);
            }
            Err(_) => {
                // Push placeholders so all slices stay parallel.
                messages.push(vec![]);
                signatures.push(Signature::from_bytes(&[0u8; 64]));
                parse_errors[i] = true;
            }
        }
    }

    let valid_count = parse_errors.iter().filter(|&&e| !e).count();

    // Below threshold: skip batch overhead, go straight to per-token verify.
    if valid_count < MIN_BATCH_SIZE {
        return verify_individually(&messages, &signatures, verifying_keys, &parse_errors);
    }

    // Build message refs for the batch call (all slots, including placeholders
    // for parse errors — the corresponding keys will just fail the math).
    let msgs_ref: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();

    match ed25519_dalek::verify_batch(&msgs_ref, &signatures, verifying_keys) {
        Ok(()) => {
            // All signatures valid.  Only parse errors are Invalid.
            parse_errors
                .iter()
                .map(|&e| {
                    if e {
                        BatchVerifyOutcome::Invalid
                    } else {
                        BatchVerifyOutcome::Valid
                    }
                })
                .collect()
        }
        Err(_) => {
            // At least one bad signature — identify which ones with individual verify.
            verify_individually(&messages, &signatures, verifying_keys, &parse_errors)
        }
    }
}

/// Parse an Ed25519 `VerifyingKey` from a PKCS#8 PEM public key string.
///
/// Cached externally by the caller (e.g. in `JwtVerifier::key_cache`) so
/// PEM parsing is only paid once per agent, not once per batch call.
pub fn verifying_key_from_pem(pem: &str) -> Result<VerifyingKey, AgentumError> {
    use ed25519_dalek::pkcs8::DecodePublicKey;
    VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| AgentumError::InvalidKey(format!("PEM decode: {e}")))
}

// ── private helpers ──────────────────────────────────────────────────────────

/// Individual-verify fallback.  Used for small batches and after batch rejection.
fn verify_individually(
    messages: &[Vec<u8>],
    signatures: &[Signature],
    verifying_keys: &[VerifyingKey],
    parse_errors: &[bool],
) -> Vec<BatchVerifyOutcome> {
    let mut results = Vec::with_capacity(messages.len());
    for i in 0..messages.len() {
        if parse_errors[i] {
            results.push(BatchVerifyOutcome::Invalid);
            continue;
        }
        let outcome = match verifying_keys[i].verify(&messages[i], &signatures[i]) {
            Ok(()) => BatchVerifyOutcome::Valid,
            Err(_) => BatchVerifyOutcome::Invalid,
        };
        results.push(outcome);
    }
    results
}

/// Split a JWT into message bytes (`header_b64.payload_b64`) and decoded `Signature`.
///
/// The message is the raw ASCII bytes of the first two dot-delimited segments —
/// exactly what `jsonwebtoken` signs/verifies, so no re-encoding is needed.
fn parse_jwt_parts(token: &str) -> Result<(Vec<u8>, Signature), AgentumError> {
    let last_dot = token.rfind('.').ok_or_else(|| {
        AgentumError::InvalidToken("malformed JWT: missing signature segment".into())
    })?;

    // Validate there is at least a header and payload (one dot before last_dot).
    if !token[..last_dot].contains('.') {
        return Err(AgentumError::InvalidToken(
            "malformed JWT: missing payload segment".into(),
        ));
    }

    let message_bytes = token.as_bytes()[..last_dot].to_vec();
    let sig_b64 = &token[last_dot + 1..];

    let sig_bytes = base64_simd::URL_SAFE_NO_PAD
        .decode_to_vec(sig_b64.as_bytes())
        .map_err(|_| AgentumError::InvalidToken("JWT signature: invalid base64url".into()))?;

    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AgentumError::InvalidToken("JWT signature: expected 64 bytes".into()))?;

    Ok((message_bytes, Signature::from_bytes(&sig_arr)))
}

// ── tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use agentum_core::models::agent::{Agent, AgentStatus, TrustLevel};
    use agentum_identity::AgentPassport;
    use chrono::Utc;
    use uuid::Uuid;

    fn make_agent(passport: &AgentPassport) -> Agent {
        Agent {
            agent_id: Uuid::new_v4(),
            tenant_id: agentum_core::SYSTEM_TENANT_ID_STR.into(),
            name: "batch-test".into(),
            owner_email: "test@example.com".into(),
            purpose: "testing".into(),
            framework: "custom".into(),
            declared_tools: vec![],
            data_classes: vec![],
            trust_level: TrustLevel::Medium,
            status: AgentStatus::Active,
            version: 1,
            public_key_pem: passport.public_key_pem(),
            shared_user_model: false,
            auth_mode: Default::default(),
            capabilities: Default::default(),
            workspace_archived_at: None,
            governance_posture: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_active: None,
        }
    }

    fn issue(passport: &AgentPassport) -> (String, VerifyingKey) {
        let agent = make_agent(passport);
        let (jwt, _, _) = passport
            .issue_session_jwt(&agent, &Uuid::new_v4().to_string(), vec![], None)
            .unwrap();
        let key = verifying_key_from_pem(&passport.public_key_pem()).unwrap();
        (jwt, key)
    }

    #[test]
    fn empty_batch_returns_empty() {
        let result = verify_batch(&[], &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn single_valid_token() {
        let passport = AgentPassport::generate();
        let (jwt, key) = issue(&passport);
        let result = verify_batch(&[jwt.as_str()], &[key]);
        assert_eq!(result, vec![BatchVerifyOutcome::Valid]);
    }

    #[test]
    fn single_tampered_token_is_invalid() {
        let passport = AgentPassport::generate();
        let (jwt, key) = issue(&passport);
        // Corrupt the last character of the signature.
        let mut tampered = jwt.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        let result = verify_batch(&[tampered.as_str()], &[key]);
        assert_eq!(result, vec![BatchVerifyOutcome::Invalid]);
    }

    #[test]
    fn batch_of_four_all_valid() {
        let passports: Vec<_> = (0..4).map(|_| AgentPassport::generate()).collect();
        let pairs: Vec<_> = passports.iter().map(issue).collect();
        let tokens: Vec<&str> = pairs.iter().map(|(jwt, _)| jwt.as_str()).collect();
        let keys: Vec<VerifyingKey> = pairs.iter().map(|(_, k)| *k).collect();

        let result = verify_batch(&tokens, &keys);
        assert!(result.iter().all(|r| *r == BatchVerifyOutcome::Valid));
    }

    #[test]
    fn batch_identifies_one_bad_among_many() {
        let passports: Vec<_> = (0..5).map(|_| AgentPassport::generate()).collect();
        let mut pairs: Vec<_> = passports.iter().map(issue).collect();

        // Tamper with token at index 2.
        let tampered = {
            let (ref jwt, _) = pairs[2];
            let mut t = jwt.clone();
            let last = t.pop().unwrap();
            t.push(if last == 'A' { 'B' } else { 'A' });
            t
        };
        pairs[2].0 = tampered;

        let tokens: Vec<&str> = pairs.iter().map(|(jwt, _)| jwt.as_str()).collect();
        let keys: Vec<VerifyingKey> = pairs.iter().map(|(_, k)| *k).collect();

        let result = verify_batch(&tokens, &keys);
        assert_eq!(result[2], BatchVerifyOutcome::Invalid);
        for (i, r) in result.iter().enumerate() {
            if i != 2 {
                assert_eq!(*r, BatchVerifyOutcome::Valid, "token {i} should be valid");
            }
        }
    }

    #[test]
    fn wrong_key_is_invalid() {
        let passport1 = AgentPassport::generate();
        let passport2 = AgentPassport::generate();
        let (jwt, _key1) = issue(&passport1);
        let key2 = verifying_key_from_pem(&passport2.public_key_pem()).unwrap();

        let result = verify_batch(&[jwt.as_str()], &[key2]);
        assert_eq!(result, vec![BatchVerifyOutcome::Invalid]);
    }
}
