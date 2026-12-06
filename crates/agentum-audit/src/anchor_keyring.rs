//! Audit-integrity trust anchor: the config-pinned keyring (M1-A1).
//!
//! The audit tamper-evidence chain resolves its Ed25519 VERIFYING keys from
//! the DBA-writable `audit_integrity_keys` table. A DBA can substitute
//! `public_key_pem` (or insert a fresh key row) to a key they control,
//! re-sign a tampered batch, and `verify()` reports GREEN — violating the
//! SOC2 CC7.2 / HIPAA §164.312(b) separation-of-duties control (the
//! data-writer must not control the verifying key).
//!
//! The fix is a tiny internal CA. A stable, deployment-global **anchor**
//! keypair signs each verifying-key row into a *certificate*
//! ([`crate::integrity::canonical_anchor_cert_bytes`]); verify cross-checks
//! the cert against the PINNED anchor public key BEFORE trusting the row.
//! The trust root moves from "DB write permission" to "possession of the
//! anchor private key" (Vault/env) — a different, non-DBA privilege domain.
//!
//! # This module (M1-A1) is INERT
//!
//! It builds the primitives ONLY: the [`AnchorKeyring`] type + its
//! sign/verify/`is_configured` methods. Nothing here is called by a live
//! runtime path yet — cert emission at mint/rotate and the config-gated
//! fail-closed verify at the 3 verify sites are wired in M1-A2.
//!
//! # Config-pinned, never the DB
//!
//! The set of trusted anchors is built at boot from CONFIG (Vault/env). A DBA
//! with Postgres R/W CANNOT add or alter a trusted anchor — that is the whole
//! point. The keyring supports a SET of anchors with `[not_before, not_after]`
//! windows and a single `sign_eligible` anchor so M1 rotation is additive
//! (v1 ships a single anchor; retired anchors stay verify-only, window-bounded).

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Fail-closed errors from anchor-key resolution / cert crypto. All crypto or
/// parse failures surface here (never `unwrap`/`panic`) so callers can treat
/// them as "reject the cert" — the security posture is deny-on-error.
#[derive(Debug, thiserror::Error)]
pub enum AnchorKeyError {
    #[error("anchor private key: {0}")]
    PrivateKey(String),
    #[error("anchor public key: {0}")]
    PublicKey(String),
    #[error("duplicate sign-eligible anchor: exactly one anchor may be sign-eligible")]
    MultipleSignEligible,
    #[error("anchor config: {0}")]
    Config(String),
}

/// One trusted anchor in the keyring: a pinned Ed25519 public key with an
/// optional validity window. Exactly one anchor in a keyring holds the private
/// [`SigningKey`] and is `sign_eligible`; retired anchors are verify-only.
pub struct TrustedAnchor {
    /// Stable identifier written into each cert's `anchor_key_id` column and
    /// bound into the signed canonical bytes. Resolves an anchor at verify.
    pub anchor_key_id: String,
    /// The pinned verifying key. Cross-checked against every cert's signature.
    pub public_key: VerifyingKey,
    /// Earliest `signed_at` this anchor may have produced (inclusive). `None` =
    /// unbounded below.
    pub not_before: Option<DateTime<Utc>>,
    /// Latest `signed_at` this anchor may have produced (inclusive). `None` =
    /// unbounded above. A retired anchor is window-bounded so a cert claiming
    /// to have been signed after retirement is rejected.
    pub not_after: Option<DateTime<Utc>>,
    /// True for the current signing anchor (which also holds the private key);
    /// false for retired verify-only anchors. Exactly one may be true.
    pub sign_eligible: bool,
    /// Per-tenant / BYOK scope of this anchor (M1-F). `None` = a GLOBAL anchor
    /// that may sign/verify any tenant's key rows (the common, backward-compatible
    /// case). `Some(tenant_id)` = a per-tenant/BYOK anchor that may ONLY sign or
    /// verify certs whose row `tenant_id` equals this value — a cert whose
    /// resolved anchor is scoped to a DIFFERENT tenant is rejected fail-closed,
    /// enforcing per-tenant isolation of the trust root. Config-pinned (never the
    /// DB), so a DBA cannot remap a tenant onto another anchor.
    pub tenant_scope: Option<String>,
    /// The private key — present iff `sign_eligible`. Used to sign new certs.
    signing_key: Option<SigningKey>,
}

impl TrustedAnchor {
    /// Build a GLOBAL verify-only (retired) anchor from a pinned public key.
    /// `tenant_scope` defaults to `None` — backward-compatible with every
    /// existing caller (M1-A2/D/E). Use [`verify_only_scoped`](Self::verify_only_scoped)
    /// for a per-tenant/BYOK verify-only anchor.
    pub fn verify_only(
        anchor_key_id: impl Into<String>,
        public_key: VerifyingKey,
        not_before: Option<DateTime<Utc>>,
        not_after: Option<DateTime<Utc>>,
    ) -> Self {
        Self::verify_only_scoped(anchor_key_id, public_key, not_before, not_after, None)
    }

    /// Build a verify-only (retired) anchor with an explicit `tenant_scope`
    /// (M1-F). `None` = global; `Some(tenant_id)` = per-tenant/BYOK.
    pub fn verify_only_scoped(
        anchor_key_id: impl Into<String>,
        public_key: VerifyingKey,
        not_before: Option<DateTime<Utc>>,
        not_after: Option<DateTime<Utc>>,
        tenant_scope: Option<String>,
    ) -> Self {
        Self {
            anchor_key_id: anchor_key_id.into(),
            public_key,
            not_before,
            not_after,
            sign_eligible: false,
            tenant_scope,
            signing_key: None,
        }
    }

    /// Build the GLOBAL sign-eligible (current) anchor from its private key. The
    /// public half is derived; the caller need not supply it separately.
    /// `tenant_scope` defaults to `None` — backward-compatible with every
    /// existing caller. Use [`sign_eligible_scoped`](Self::sign_eligible_scoped)
    /// for a per-tenant/BYOK sign-eligible anchor.
    pub fn sign_eligible(
        anchor_key_id: impl Into<String>,
        signing_key: SigningKey,
        not_before: Option<DateTime<Utc>>,
        not_after: Option<DateTime<Utc>>,
    ) -> Self {
        Self::sign_eligible_scoped(anchor_key_id, signing_key, not_before, not_after, None)
    }

    /// Build a sign-eligible (current) anchor with an explicit `tenant_scope`
    /// (M1-F). `None` = global; `Some(tenant_id)` = per-tenant/BYOK signer.
    pub fn sign_eligible_scoped(
        anchor_key_id: impl Into<String>,
        signing_key: SigningKey,
        not_before: Option<DateTime<Utc>>,
        not_after: Option<DateTime<Utc>>,
        tenant_scope: Option<String>,
    ) -> Self {
        let public_key = signing_key.verifying_key();
        Self {
            anchor_key_id: anchor_key_id.into(),
            public_key,
            not_before,
            not_after,
            sign_eligible: true,
            tenant_scope,
            signing_key: Some(signing_key),
        }
    }

    /// True iff `signed_at` falls inside this anchor's `[not_before, not_after]`
    /// window (inclusive; `None` bounds are unbounded).
    fn in_window(&self, signed_at: DateTime<Utc>) -> bool {
        if let Some(nb) = self.not_before {
            if signed_at < nb {
                return false;
            }
        }
        if let Some(na) = self.not_after {
            if signed_at > na {
                return false;
            }
        }
        true
    }
}

/// A config-pinned SET of trusted anchor keys. Built at boot; NEVER from the DB.
#[derive(Default)]
pub struct AnchorKeyring {
    anchors: Vec<TrustedAnchor>,
}

impl AnchorKeyring {
    /// Empty keyring — an unanchored deploy. [`is_configured`](Self::is_configured)
    /// returns false; M1-A2 degrades + WARNs (owner decision D2 = transition-degrade).
    pub fn empty() -> Self {
        Self {
            anchors: Vec::new(),
        }
    }

    /// Build from a set of anchors. Enforces the "at most one sign-eligible
    /// anchor PER tenant-scope" invariant fail-closed (M1-F). Globally there may
    /// be at most one global (`tenant_scope == None`) sign-eligible anchor plus at
    /// most one sign-eligible anchor for each distinct `tenant_scope`. Zero
    /// sign-eligible is a valid verify-only deploy that cannot mint new certs.
    /// (Backward compat: a set with a single global sign-eligible anchor is
    /// accepted exactly as before.)
    pub fn new(anchors: Vec<TrustedAnchor>) -> Result<Self, AnchorKeyError> {
        let mut seen_scopes: Vec<Option<&str>> = Vec::new();
        for a in anchors.iter().filter(|a| a.sign_eligible) {
            let scope = a.tenant_scope.as_deref();
            if seen_scopes.contains(&scope) {
                return Err(AnchorKeyError::MultipleSignEligible);
            }
            seen_scopes.push(scope);
        }
        Ok(Self { anchors })
    }

    /// True iff at least one anchor public key is pinned. Drives the
    /// deploy-level "anchored vs degrade" decision in M1-A2 — a CONFIG-level
    /// flag, NEVER a per-row nullable check (adversarial amendment 1: a DBA
    /// must not be able to `NULL` one row's cert to ride the degrade branch).
    pub fn is_configured(&self) -> bool {
        !self.anchors.is_empty()
    }

    /// The GLOBAL anchor to sign NEW certs with: `(anchor_key_id, &SigningKey)`.
    /// Prefers the global (`tenant_scope == None`) sign-eligible anchor and skips
    /// per-tenant/BYOK signers (those are reached via
    /// [`sign_eligible_key_for_tenant`](Self::sign_eligible_key_for_tenant)).
    /// `None` on a verify-only or unanchored deploy. Retained for callers that
    /// have no tenant context (e.g. bless / auditor-export cert emission).
    pub fn sign_eligible_key(&self) -> Option<(&str, &SigningKey)> {
        self.anchors.iter().find_map(|a| {
            if a.tenant_scope.is_some() {
                return None;
            }
            a.signing_key
                .as_ref()
                .map(|sk| (a.anchor_key_id.as_str(), sk))
        })
    }

    /// The anchor to sign a NEW cert for `tenant_id` with (M1-F). Prefers a
    /// `sign_eligible` anchor whose `tenant_scope == Some(tenant_id)` (that
    /// tenant's BYOK signer); falls back to the GLOBAL (`tenant_scope == None`)
    /// sign-eligible anchor when the tenant has no BYOK signer. `None` on a
    /// verify-only or unanchored deploy. Backward compat: with only a global
    /// sign-eligible anchor this returns exactly what `sign_eligible_key` does.
    pub fn sign_eligible_key_for_tenant(&self, tenant_id: &str) -> Option<(&str, &SigningKey)> {
        // 1) Prefer a BYOK signer scoped to this exact tenant.
        let scoped = self.anchors.iter().find_map(|a| {
            if a.tenant_scope.as_deref() != Some(tenant_id) {
                return None;
            }
            a.signing_key
                .as_ref()
                .map(|sk| (a.anchor_key_id.as_str(), sk))
        });
        // 2) Fall back to the global sign-eligible anchor.
        scoped.or_else(|| self.sign_eligible_key())
    }

    /// Sign `cert_bytes` (from [`crate::integrity::canonical_anchor_cert_bytes`])
    /// with the GLOBAL sign-eligible anchor. Returns `(anchor_key_id,
    /// signature_hex)`. `None` if there is no global sign-eligible anchor.
    pub fn sign_cert(&self, cert_bytes: &[u8]) -> Option<(String, String)> {
        self.sign_eligible_key().map(|(anchor_key_id, sk)| {
            let sig: Signature = sk.sign(cert_bytes);
            (anchor_key_id.to_string(), hex::encode(sig.to_bytes()))
        })
    }

    /// Sign `cert_bytes` for `tenant_id` (M1-F): use that tenant's BYOK
    /// sign-eligible anchor when it exists, else the global sign-eligible anchor
    /// (same resolution as [`sign_eligible_key_for_tenant`](Self::sign_eligible_key_for_tenant)).
    /// Returns `(anchor_key_id, signature_hex)`; `None` if no anchor can sign.
    pub fn sign_cert_for_tenant(
        &self,
        cert_bytes: &[u8],
        tenant_id: &str,
    ) -> Option<(String, String)> {
        self.sign_eligible_key_for_tenant(tenant_id)
            .map(|(anchor_key_id, sk)| {
                let sig: Signature = sk.sign(cert_bytes);
                (anchor_key_id.to_string(), hex::encode(sig.to_bytes()))
            })
    }

    /// Verify a cert signature against the pinned anchor set, GLOBAL anchors only
    /// (backward-compatible: this is exactly the pre-M1-F behavior when the whole
    /// keyring is global). A cert whose resolved anchor is per-tenant/BYOK-scoped
    /// (`tenant_scope == Some(_)`) is REJECTED here — use
    /// [`verify_cert_for_tenant`](Self::verify_cert_for_tenant) to accept a
    /// scoped anchor for its own tenant. Fail-closed on EVERY branch.
    pub fn verify_cert(
        &self,
        cert_bytes: &[u8],
        anchor_key_id: &str,
        signature_hex: &str,
        signed_at: DateTime<Utc>,
    ) -> bool {
        self.verify_cert_inner(cert_bytes, anchor_key_id, signature_hex, signed_at, None)
    }

    /// Tenant-aware cert verification (M1-F). The anchor resolved by
    /// `anchor_key_id` is accepted ONLY if it is GLOBAL (`tenant_scope == None`)
    /// OR its `tenant_scope == Some(row_tenant)`. A cert whose anchor is scoped to
    /// a DIFFERENT tenant is REJECTED fail-closed — this enforces per-tenant
    /// isolation of the trust root (tenant A's BYOK-anchored cert presented for
    /// tenant B does not verify). All existing checks (unknown id, window,
    /// signature) still apply.
    pub fn verify_cert_for_tenant(
        &self,
        cert_bytes: &[u8],
        anchor_key_id: &str,
        signature_hex: &str,
        signed_at: DateTime<Utc>,
        row_tenant: &str,
    ) -> bool {
        self.verify_cert_inner(
            cert_bytes,
            anchor_key_id,
            signature_hex,
            signed_at,
            Some(row_tenant),
        )
    }

    /// Shared verify core. `row_tenant`:
    /// * `None` — legacy/global path: only a GLOBAL anchor is accepted.
    /// * `Some(t)` — tenant-aware path: a global anchor OR an anchor scoped to
    ///   exactly `t` is accepted; any other scope is rejected.
    fn verify_cert_inner(
        &self,
        cert_bytes: &[u8],
        anchor_key_id: &str,
        signature_hex: &str,
        signed_at: DateTime<Utc>,
        row_tenant: Option<&str>,
    ) -> bool {
        // Resolve the anchor by id — a cert naming an unknown anchor is rejected.
        let anchor = match self
            .anchors
            .iter()
            .find(|a| a.anchor_key_id == anchor_key_id)
        {
            Some(a) => a,
            None => return false,
        };

        // Per-tenant isolation of the trust root (M1-F, fail-closed):
        // a per-tenant/BYOK anchor is accepted ONLY for its own tenant.
        match anchor.tenant_scope.as_deref() {
            None => {} // global anchor: valid for any tenant.
            Some(scope) => match row_tenant {
                // Scoped anchor is accepted only if the row's tenant matches.
                Some(t) if t == scope => {}
                // Cross-tenant use (or no tenant context) → reject.
                _ => return false,
            },
        }

        // Reject a cert whose signed_at falls outside the anchor's window
        // (anti-back-dating + retired-anchor bound).
        if !anchor.in_window(signed_at) {
            return false;
        }

        // Decode the hex signature, fail-closed on malformed input.
        let sig_bytes = match hex::decode(signature_hex) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let sig_arr: [u8; 64] = match sig_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let signature = Signature::from_bytes(&sig_arr);

        anchor
            .public_key
            .verify_strict(cert_bytes, &signature)
            .is_ok()
    }
}

// ─── PEM / hex key material parsing (fail-closed, Result-returning) ───────────

/// Parse an Ed25519 VERIFYING key from PEM-encoded text. Mirrors the api-side
/// `parse_ed25519_public_key_pem`: accepts the raw 32-byte form the audit
/// signer writes and the DER-wrapped SubjectPublicKeyInfo form. Fail-closed.
pub fn parse_anchor_public_key_pem(pem: &str) -> Result<VerifyingKey, AnchorKeyError> {
    let base64_data = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        base64_data.trim(),
    )
    .map_err(|e| AnchorKeyError::PublicKey(format!("base64 decode: {e}")))?;

    if decoded.len() == 32 {
        let key_bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| AnchorKeyError::PublicKey("32-byte slice conversion".to_string()))?;
        return VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| AnchorKeyError::PublicKey(format!("invalid Ed25519 key: {e}")));
    }
    if decoded.len() >= 44 {
        let key_bytes: [u8; 32] = decoded[12..44]
            .try_into()
            .map_err(|_| AnchorKeyError::PublicKey("DER 32-byte extract".to_string()))?;
        return VerifyingKey::from_bytes(&key_bytes)
            .map_err(|e| AnchorKeyError::PublicKey(format!("invalid Ed25519 key: {e}")));
    }
    Err(AnchorKeyError::PublicKey(format!(
        "PEM payload {} bytes, expected 32 (raw) or >= 44 (DER)",
        decoded.len()
    )))
}

/// Parse an Ed25519 SIGNING key from a 32-byte seed supplied as hex or PEM.
/// Mirrors the `AGENTUM_SERVICE_SECRET_HEX` env pattern: a bare 64-hex string
/// is the 32-byte seed; a `-----BEGIN ...-----` block is base64-decoded first.
/// Fail-closed (parse errors → `Err`, never panic).
pub fn parse_anchor_signing_key(material: &str) -> Result<SigningKey, AnchorKeyError> {
    let trimmed = material.trim();
    let seed: [u8; 32] = if trimmed.starts_with("-----") {
        let base64_data = trimmed
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            base64_data.trim(),
        )
        .map_err(|e| AnchorKeyError::PrivateKey(format!("base64 decode: {e}")))?;
        // Accept a raw 32-byte seed or a PKCS#8-wrapped Ed25519 private key
        // (the 32-byte seed is the last 32 bytes of the standard 48-byte DER).
        if decoded.len() == 32 {
            decoded
                .try_into()
                .map_err(|_| AnchorKeyError::PrivateKey("32-byte seed conversion".to_string()))?
        } else if decoded.len() >= 32 {
            let start = decoded.len() - 32;
            decoded[start..]
                .try_into()
                .map_err(|_| AnchorKeyError::PrivateKey("32-byte seed extract".to_string()))?
        } else {
            return Err(AnchorKeyError::PrivateKey(format!(
                "PEM payload {} bytes, expected >= 32",
                decoded.len()
            )));
        }
    } else {
        let decoded = hex::decode(trimmed)
            .map_err(|e| AnchorKeyError::PrivateKey(format!("hex decode: {e}")))?;
        decoded.try_into().map_err(|v: Vec<u8>| {
            AnchorKeyError::PrivateKey(format!("expected 32-byte seed, got {} bytes", v.len()))
        })?
    };
    Ok(SigningKey::from_bytes(&seed))
}

/// Derive a stable `anchor_key_id` from a verifying key: `sha256(pubkey)[..16]`
/// hex (16 hex chars / 8 bytes). Deterministic, so the same anchor key always
/// yields the same id — used when the operator does not supply an explicit id.
pub fn derive_anchor_key_id(public_key: &VerifyingKey) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(public_key.to_bytes());
    hex::encode(&digest[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity::canonical_anchor_cert_bytes;
    use chrono::TimeZone;

    fn fixed_signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn sample_cert_bytes(signed_at: &str) -> Vec<u8> {
        canonical_anchor_cert_bytes(
            "anchor-1",
            "key-abc",
            "tenant-x",
            "-----BEGIN ED25519 PUBLIC KEY-----\nAAAA\n-----END ED25519 PUBLIC KEY-----",
            "2026-07-12T00:00:00+00:00",
            None,
            signed_at,
        )
    }

    // (a) sign a cert with the sign_eligible anchor → verify_cert true.
    #[test]
    fn sign_and_verify_happy_path() {
        let sk = fixed_signing_key(1);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible(
            "anchor-1", sk, None, None,
        )])
        .unwrap();

        let signed_at = "2026-07-12T12:00:00+00:00";
        let cert_bytes = sample_cert_bytes(signed_at);
        let (anchor_key_id, sig_hex) = keyring.sign_cert(&cert_bytes).unwrap();
        assert_eq!(anchor_key_id, "anchor-1");

        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        assert!(keyring.verify_cert(&cert_bytes, "anchor-1", &sig_hex, ts));
    }

    // (b) tamper any bound field → false. We cover key_id/tenant_id/pubkey/
    // rotated_at/signed_at by re-canonicalising with one field changed and
    // verifying the ORIGINAL signature against the tampered bytes.
    #[test]
    fn tamper_bound_fields_rejected() {
        let sk = fixed_signing_key(2);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible(
            "anchor-1", sk, None, None,
        )])
        .unwrap();
        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        let orig = sample_cert_bytes(signed_at);
        let (_id, sig_hex) = keyring.sign_cert(&orig).unwrap();

        // Tamper key_id.
        let t_key_id = canonical_anchor_cert_bytes(
            "anchor-1",
            "key-EVIL",
            "tenant-x",
            "-----BEGIN ED25519 PUBLIC KEY-----\nAAAA\n-----END ED25519 PUBLIC KEY-----",
            "2026-07-12T00:00:00+00:00",
            None,
            signed_at,
        );
        assert!(!keyring.verify_cert(&t_key_id, "anchor-1", &sig_hex, ts));

        // Tamper tenant_id.
        let t_tenant = canonical_anchor_cert_bytes(
            "anchor-1",
            "key-abc",
            "tenant-EVIL",
            "-----BEGIN ED25519 PUBLIC KEY-----\nAAAA\n-----END ED25519 PUBLIC KEY-----",
            "2026-07-12T00:00:00+00:00",
            None,
            signed_at,
        );
        assert!(!keyring.verify_cert(&t_tenant, "anchor-1", &sig_hex, ts));

        // Tamper public_key_pem (the substitution attack the control defeats).
        let t_pubkey = canonical_anchor_cert_bytes(
            "anchor-1",
            "key-abc",
            "tenant-x",
            "-----BEGIN ED25519 PUBLIC KEY-----\nEVIL\n-----END ED25519 PUBLIC KEY-----",
            "2026-07-12T00:00:00+00:00",
            None,
            signed_at,
        );
        assert!(!keyring.verify_cert(&t_pubkey, "anchor-1", &sig_hex, ts));

        // Tamper rotated_at (un-rotate rollback).
        let t_rotated = canonical_anchor_cert_bytes(
            "anchor-1",
            "key-abc",
            "tenant-x",
            "-----BEGIN ED25519 PUBLIC KEY-----\nAAAA\n-----END ED25519 PUBLIC KEY-----",
            "2026-07-12T00:00:00+00:00",
            Some("2026-08-01T00:00:00+00:00"),
            signed_at,
        );
        assert!(!keyring.verify_cert(&t_rotated, "anchor-1", &sig_hex, ts));

        // Tamper signed_at (the cert-bytes carry it; changing it breaks the sig).
        let t_signed = sample_cert_bytes("2026-07-12T13:00:00+00:00");
        assert!(!keyring.verify_cert(&t_signed, "anchor-1", &sig_hex, ts));
    }

    // (c) anchor_key_id not in the set → false.
    #[test]
    fn unknown_anchor_key_id_rejected() {
        let sk = fixed_signing_key(3);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible(
            "anchor-1", sk, None, None,
        )])
        .unwrap();
        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        let cert_bytes = sample_cert_bytes(signed_at);
        let (_id, sig_hex) = keyring.sign_cert(&cert_bytes).unwrap();

        // Same (valid) signature, but a cert claiming an anchor we don't pin.
        assert!(!keyring.verify_cert(&cert_bytes, "anchor-UNKNOWN", &sig_hex, ts));
    }

    // (d) signed_at outside the anchor's window → false.
    #[test]
    fn out_of_window_signed_at_rejected() {
        let not_before = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let not_after = Utc.with_ymd_and_hms(2026, 6, 30, 23, 59, 59).unwrap();
        let sk = fixed_signing_key(4);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible(
            "anchor-1",
            sk,
            Some(not_before),
            Some(not_after),
        )])
        .unwrap();

        // Sign a cert whose signed_at is AFTER not_after.
        let signed_at = "2026-07-12T12:00:00+00:00";
        let cert_bytes = sample_cert_bytes(signed_at);
        let (_id, sig_hex) = keyring.sign_cert(&cert_bytes).unwrap();
        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        // Signature itself is valid, but signed_at is out of window → reject.
        assert!(!keyring.verify_cert(&cert_bytes, "anchor-1", &sig_hex, ts));

        // In-window signed_at with a re-signed cert verifies.
        let in_window = "2026-03-15T12:00:00+00:00";
        let in_bytes = sample_cert_bytes(in_window);
        let (_id2, sig_hex2) = keyring.sign_cert(&in_bytes).unwrap();
        let ts2: DateTime<Utc> = in_window.parse().unwrap();
        assert!(keyring.verify_cert(&in_bytes, "anchor-1", &sig_hex2, ts2));
    }

    // (e) retired (verify-only) anchor verifies an in-window cert but is NOT
    // returned by sign_eligible_key().
    #[test]
    fn retired_anchor_verifies_but_not_sign_eligible() {
        // Produce a cert with a known key, then pin only its PUBLIC half as a
        // verify-only anchor.
        let sk = fixed_signing_key(5);
        let pubkey = sk.verifying_key();
        let signed_at = "2026-03-15T12:00:00+00:00";
        let cert_bytes = sample_cert_bytes(signed_at);
        let sig: Signature = sk.sign(&cert_bytes);
        let sig_hex = hex::encode(sig.to_bytes());
        let ts: DateTime<Utc> = signed_at.parse().unwrap();

        let not_after = Utc.with_ymd_and_hms(2026, 6, 30, 0, 0, 0).unwrap();
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::verify_only(
            "anchor-1",
            pubkey,
            None,
            Some(not_after),
        )])
        .unwrap();

        // Verifies an in-window cert.
        assert!(keyring.verify_cert(&cert_bytes, "anchor-1", &sig_hex, ts));
        // But is not sign-eligible (retired).
        assert!(keyring.sign_eligible_key().is_none());
        assert!(keyring.sign_cert(&cert_bytes).is_none());
        // is_configured is still true (an anchor pubkey is pinned).
        assert!(keyring.is_configured());
    }

    // (f) is_configured() false when no anchor pinned.
    #[test]
    fn unanchored_deploy_not_configured() {
        let keyring = AnchorKeyring::empty();
        assert!(!keyring.is_configured());
        assert!(keyring.sign_eligible_key().is_none());
        assert!(keyring.sign_cert(b"anything").is_none());
        // And verify always fails-closed on an empty keyring.
        let ts: DateTime<Utc> = "2026-07-12T12:00:00+00:00".parse().unwrap();
        assert!(!keyring.verify_cert(b"bytes", "anchor-1", "00", ts));
    }

    #[test]
    fn multiple_sign_eligible_rejected() {
        let a = TrustedAnchor::sign_eligible("a", fixed_signing_key(6), None, None);
        let b = TrustedAnchor::sign_eligible("b", fixed_signing_key(7), None, None);
        assert!(matches!(
            AnchorKeyring::new(vec![a, b]),
            Err(AnchorKeyError::MultipleSignEligible)
        ));
    }

    // ─── M1-F: per-tenant / BYOK anchor via the tenant_scope seam ───────────

    fn tenant_cert_bytes(tenant: &str, signed_at: &str) -> Vec<u8> {
        canonical_anchor_cert_bytes(
            "anchor-1",
            "key-abc",
            tenant,
            "-----BEGIN ED25519 PUBLIC KEY-----\nAAAA\n-----END ED25519 PUBLIC KEY-----",
            "2026-07-12T00:00:00+00:00",
            None,
            signed_at,
        )
    }

    // M1-F (a): a tenant WITH a per-tenant sign-eligible anchor gets certs under
    // that anchor and verify_cert_for_tenant is GREEN for its own tenant.
    #[test]
    fn per_tenant_signer_certifies_and_verifies_own_tenant() {
        let sk = fixed_signing_key(20);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible_scoped(
            "anchor-1",
            sk,
            None,
            None,
            Some("tenant-a".to_string()),
        )])
        .unwrap();

        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        let cert_bytes = tenant_cert_bytes("tenant-a", signed_at);

        // The tenant's BYOK anchor is the one selected to sign.
        let (aki, sig) = keyring
            .sign_cert_for_tenant(&cert_bytes, "tenant-a")
            .unwrap();
        assert_eq!(aki, "anchor-1");
        assert!(keyring.verify_cert_for_tenant(&cert_bytes, "anchor-1", &sig, ts, "tenant-a"));
    }

    // M1-F (b): a tenant WITHOUT a per-tenant anchor falls back to the global
    // sign-eligible anchor, and that global anchor verifies for any tenant.
    #[test]
    fn tenant_without_byok_falls_back_to_global() {
        let global = fixed_signing_key(21);
        let byok = fixed_signing_key(22);
        let keyring = AnchorKeyring::new(vec![
            TrustedAnchor::sign_eligible("global", global, None, None),
            TrustedAnchor::verify_only_scoped(
                "byok-a",
                byok.verifying_key(),
                None,
                None,
                Some("tenant-a".to_string()),
            ),
        ])
        .unwrap();

        // tenant-b has no BYOK signer → global anchor selected.
        let (aki, _) = keyring
            .sign_eligible_key_for_tenant("tenant-b")
            .map(|(id, sk)| (id.to_string(), sk.to_bytes()))
            .unwrap();
        assert_eq!(aki, "global");

        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        let cert_bytes = tenant_cert_bytes("tenant-b", signed_at);
        let (gaki, sig) = keyring
            .sign_cert_for_tenant(&cert_bytes, "tenant-b")
            .unwrap();
        assert_eq!(gaki, "global");
        // Global anchor verifies tenant-b's cert.
        assert!(keyring.verify_cert_for_tenant(&cert_bytes, "global", &sig, ts, "tenant-b"));
    }

    // M1-F (c): CROSS-TENANT ISOLATION — a cert whose anchor is tenant A's
    // per-tenant anchor, presented for tenant B, is REJECTED (fail-closed) even
    // though the Ed25519 signature over the bytes is cryptographically valid.
    #[test]
    fn cross_tenant_byok_anchor_rejected() {
        let sk = fixed_signing_key(23);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible_scoped(
            "anchor-1",
            sk,
            None,
            None,
            Some("tenant-a".to_string()),
        )])
        .unwrap();

        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();

        // A genuine, valid cert bound to tenant-a, signed by tenant-a's anchor.
        let cert_a = tenant_cert_bytes("tenant-a", signed_at);
        let (_aki, sig_a) = keyring.sign_cert_for_tenant(&cert_a, "tenant-a").unwrap();
        // Accepted for its own tenant.
        assert!(keyring.verify_cert_for_tenant(&cert_a, "anchor-1", &sig_a, ts, "tenant-a"));

        // Attacker forges a tenant-b row and re-signs it with the (compromised?)
        // tenant-a anchor. The signature is cryptographically valid over cert_b,
        // but the anchor is scoped to tenant-a → presenting it for tenant-b is
        // REJECTED by the scope guard before the signature is even trusted.
        let cert_b = tenant_cert_bytes("tenant-b", signed_at);
        let sk_a = fixed_signing_key(23);
        let sig_b = hex::encode(sk_a.sign(&cert_b).to_bytes());
        assert!(!keyring.verify_cert_for_tenant(&cert_b, "anchor-1", &sig_b, ts, "tenant-b"));
    }

    // M1-F (c'): there is NO global fallback signer for a tenant when only a
    // scoped anchor exists → signing for a different tenant returns None
    // (fail-closed: we do not sign a foreign-tenant cert under a BYOK anchor).
    #[test]
    fn scoped_only_no_fallback_signer_for_other_tenant() {
        let sk = fixed_signing_key(24);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible_scoped(
            "anchor-1",
            sk,
            None,
            None,
            Some("tenant-a".to_string()),
        )])
        .unwrap();
        assert!(keyring.sign_eligible_key_for_tenant("tenant-a").is_some());
        assert!(keyring.sign_eligible_key_for_tenant("tenant-b").is_none());
        // The global-only accessor never returns a scoped anchor.
        assert!(keyring.sign_eligible_key().is_none());
    }

    // M1-F (d): a GLOBAL anchor still verifies any tenant's cert (backward
    // compat) and verify_cert (the legacy global-only entry) is unchanged.
    #[test]
    fn global_anchor_verifies_any_tenant_backward_compat() {
        let sk = fixed_signing_key(25);
        let keyring =
            AnchorKeyring::new(vec![TrustedAnchor::sign_eligible("g", sk, None, None)]).unwrap();
        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();

        for tenant in ["tenant-a", "tenant-b", "tenant-c"] {
            let cert_bytes = tenant_cert_bytes(tenant, signed_at);
            let (aki, sig) = keyring.sign_cert_for_tenant(&cert_bytes, tenant).unwrap();
            assert_eq!(aki, "g");
            // Tenant-aware verify: global anchor accepted for every tenant.
            assert!(keyring.verify_cert_for_tenant(&cert_bytes, "g", &sig, ts, tenant));
            // Legacy global-only verify: unchanged, still accepts the global cert.
            assert!(keyring.verify_cert(&cert_bytes, "g", &sig, ts));
        }
    }

    // M1-F: the legacy verify_cert (no tenant) REJECTS a scoped anchor — it only
    // trusts global anchors, preserving the pre-M1-F contract for callers with no
    // tenant context.
    #[test]
    fn legacy_verify_cert_rejects_scoped_anchor() {
        let sk = fixed_signing_key(26);
        let keyring = AnchorKeyring::new(vec![TrustedAnchor::sign_eligible_scoped(
            "anchor-1",
            sk,
            None,
            None,
            Some("tenant-a".to_string()),
        )])
        .unwrap();
        let signed_at = "2026-07-12T12:00:00+00:00";
        let ts: DateTime<Utc> = signed_at.parse().unwrap();
        let cert_bytes = tenant_cert_bytes("tenant-a", signed_at);
        let (_aki, sig) = keyring
            .sign_cert_for_tenant(&cert_bytes, "tenant-a")
            .unwrap();
        // Tenant-aware verify for the right tenant → OK.
        assert!(keyring.verify_cert_for_tenant(&cert_bytes, "anchor-1", &sig, ts, "tenant-a"));
        // Legacy (global-only) verify → REJECT (anchor is scoped).
        assert!(!keyring.verify_cert(&cert_bytes, "anchor-1", &sig, ts));
    }

    // M1-F: a global + a per-tenant sign-eligible anchor coexist (one per scope).
    #[test]
    fn one_sign_eligible_per_scope_allowed() {
        let global = TrustedAnchor::sign_eligible("g", fixed_signing_key(27), None, None);
        let byok = TrustedAnchor::sign_eligible_scoped(
            "b",
            fixed_signing_key(28),
            None,
            None,
            Some("tenant-a".to_string()),
        );
        let keyring = AnchorKeyring::new(vec![global, byok]).unwrap();
        // tenant-a resolves to its BYOK signer; others to the global signer.
        assert_eq!(
            keyring
                .sign_eligible_key_for_tenant("tenant-a")
                .map(|(id, _)| id),
            Some("b")
        );
        assert_eq!(
            keyring
                .sign_eligible_key_for_tenant("tenant-z")
                .map(|(id, _)| id),
            Some("g")
        );
    }

    // M1-F: two sign-eligible anchors for the SAME scope is still rejected.
    #[test]
    fn two_sign_eligible_same_scope_rejected() {
        let a = TrustedAnchor::sign_eligible_scoped(
            "a",
            fixed_signing_key(29),
            None,
            None,
            Some("tenant-a".to_string()),
        );
        let b = TrustedAnchor::sign_eligible_scoped(
            "b",
            fixed_signing_key(30),
            None,
            None,
            Some("tenant-a".to_string()),
        );
        assert!(matches!(
            AnchorKeyring::new(vec![a, b]),
            Err(AnchorKeyError::MultipleSignEligible)
        ));
    }

    #[test]
    fn parse_signing_key_hex_roundtrip() {
        let seed = [9u8; 32];
        let hex_seed = hex::encode(seed);
        let sk = parse_anchor_signing_key(&hex_seed).unwrap();
        assert_eq!(sk.to_bytes(), seed);
    }

    #[test]
    fn parse_public_key_pem_roundtrip() {
        let sk = fixed_signing_key(11);
        let pubkey = sk.verifying_key();
        let pem = format!(
            "-----BEGIN ED25519 PUBLIC KEY-----\n{}\n-----END ED25519 PUBLIC KEY-----",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                pubkey.to_bytes()
            )
        );
        let parsed = parse_anchor_public_key_pem(&pem).unwrap();
        assert_eq!(parsed.to_bytes(), pubkey.to_bytes());
    }

    #[test]
    fn derive_anchor_key_id_is_stable() {
        let sk = fixed_signing_key(12);
        let pubkey = sk.verifying_key();
        assert_eq!(derive_anchor_key_id(&pubkey), derive_anchor_key_id(&pubkey));
        assert_eq!(derive_anchor_key_id(&pubkey).len(), 16);
    }
}
