# Cryptography

Agentum uses modern, well-audited cryptographic primitives throughout. This document describes each primitive, where it's used, and the key sizes.

---

## Summary

| Use Case | Algorithm | Key Size | Library |
|---|---|---|---|
| Agent identity keypairs | Ed25519 | 256-bit | `ring` |
| Agent private key encryption | AES-256-GCM | 256-bit | `ring` |
| Credential encryption at rest | AES-256-GCM | 256-bit | `ring` |
| Session JWT signing (default) | HS256 (HMAC-SHA256) | 256-bit | `jsonwebtoken` |
| Session JWT signing (high-trust) | EdDSA (Ed25519) | 256-bit | `jsonwebtoken` + `ring` |
| Operator API header auth | HMAC-SHA256 | 256-bit | `hmac` + `sha2` |
| Capability token signing | HMAC-SHA256 | 256-bit | `hmac` + `sha2` |
| Delegation chain signing | HMAC-SHA256 | 256-bit | `hmac` + `sha2` |
| JWT revocation bloom filter | XOR8 | — | `xorf` |
| Policy change detection | SHA-256 | — | `sha2` |
| Password hashing (operators) | bcrypt | cost 12 | `bcrypt` |
| TLS interception (gateway) | TLS 1.2/1.3 | — | `rustls` |
| Certificate generation (gateway) | RSA-2048 + ECDSA | 2048-bit / 256-bit | `rcgen` |

---

## Ed25519 — Agent Identity

Every agent gets a unique **Ed25519 keypair** at registration. Ed25519 is:
- Designed for fast signing and verification (~100µs verify)
- Immune to timing attacks (constant-time implementation in `ring`)
- Small key sizes (32 bytes public, 64 bytes private)
- Secure against quantum computers? No — but post-quantum migration path exists

**Key lifecycle:**
```
Registration:
  ring::signature::Ed25519KeyPair::generate()
  → (public_key_pem, private_key_bytes)

Storage:
  public_key_pem → agents.public_key_pem (plaintext — it's public)
  private_key_bytes → AES-256-GCM encrypt → agents.private_key_enc

JWT signing (high-trust agents):
  ring::signature::EcKeyPair::sign(message, &private_key)

JWT verification:
  ring::signature::UnparsedPublicKey::verify(message, signature, &public_key)
```

---

## AES-256-GCM — Encryption at Rest

Agent private keys and vault credentials are encrypted at rest with AES-256-GCM:
- **Authenticated encryption:** the tag proves the ciphertext wasn't tampered with
- **256-bit key:** `AGENTUM_ENCRYPTION_KEY_HEX` (32 bytes = 64 hex chars)
- **12-byte random nonce:** generated fresh for every encryption (never reused)

**Format:**
```
stored = base64(nonce || ciphertext || tag)
         [12 bytes | variable | 16 bytes]
```

**Decryption:**
```rust
let nonce = GenericArray::from_slice(&data[..12]);
let tag_and_ciphertext = &data[12..];
let plaintext = cipher.decrypt(nonce, tag_and_ciphertext)?;
```

**Key rotation:** To rotate `AGENTUM_ENCRYPTION_KEY_HEX`:
1. Generate new key: `openssl rand -hex 32`
2. Re-encrypt all `agents.private_key_enc` and `credentials.encrypted_value` with new key
3. Update `AGENTUM_ENCRYPTION_KEY_HEX` and restart

There is no built-in rotation tool — write a migration script that decrypts with old key and re-encrypts with new key.

---

## HMAC-SHA256 — Operator API Authentication

The dashboard → API communication is protected by HMAC-SHA256 signed headers:

**Header format:**
```
X-Agentum-Operator: {email}|{role}|{tenant_id}|{window}.{hmac_hex}
```

**HMAC computation:**
```
payload = "{email}|{role}|{tenant_id}|{window}"
key     = bytes.fromhex(AGENTUM_OPERATOR_SECRET_HEX)  # 32 bytes
hmac    = HMAC-SHA256(key, payload.encode("utf-8"))
header  = f"{payload}.{hmac.hexdigest()}"
```

**Window-based replay protection:**
```
window = floor(unix_timestamp / 300)  # Changes every 5 minutes
```

Server accepts headers where `window` is `current ± 1` (10-minute total tolerance). This allows for up to 5 minutes of clock skew without allowing indefinite replay.

**Why HMAC and not JWT?** The operator header is stateless — no database lookup needed. The server just recomputes the HMAC and compares. JWTs require key management and revocation infrastructure.

---

## JWT — Agent Sessions

Agent sessions use JWT tokens:

**HS256 (default):**
```
Header: {"alg": "HS256", "typ": "JWT"}
Payload: {
  "sub": "550e8400-...",   // agent_id
  "jti": "unique-id",       // for revocation
  "iat": 1705315200,
  "exp": 1705401600,        // 24h from iat
  "net": {"ip": "10.0.0.5"} // network context
}
Signature: HMAC-SHA256(base64(header) + "." + base64(payload), HMAC_SECRET)
```

**EdDSA (high-trust agents):**
Same structure but signed with the agent's Ed25519 private key. Verifier uses the agent's public key (from PostgreSQL). This binds the JWT to the agent's cryptographic identity.

---

## XOR8 Bloom Filter — JWT Revocation

Revoked JWT JTIs are stored in an **XOR8 bloom filter** loaded at startup:

- **False positive rate:** ~0.3% (1 in 333 valid JTIs may be incorrectly flagged as revoked)
- **Action on false positive:** Return 401; legitimate agent re-authenticates
- **Load time:** ~10ms to build from PostgreSQL
- **Lookup time:** ~10ns (three memory accesses, no hash collisions)
- **Space efficiency:** 8 bits per element

**Why bloom filter vs database lookup?** Every gateway request would require a database round-trip to check revocation. With 1M requests/minute, that's 1M database reads/minute. The bloom filter reduces this to zero database reads for non-revoked tokens.

**New revocations:** Added to PostgreSQL + published to Redis pub/sub. All gateway instances receive the update via subscription and rebuild the bloom filter.

---

## bcrypt — Operator Passwords

Operator dashboard passwords are hashed with **bcrypt at cost factor 12**:

- Cost 12 requires ~250ms to compute (intentionally slow for brute-force resistance)
- Hash stored in `operators.password_hash`
- Never stored in plaintext, never logged

```rust
let hash = bcrypt::hash(password, 12)?;
bcrypt::verify(password, &hash)?;
```

---

## SHA-256 — Policy Change Detection

Cedar policy files are hashed with SHA-256 to detect changes without re-parsing:

```
policy_hash = hex(SHA-256(policy_text.as_bytes()))  // 64 hex chars
```

This hash is returned in every authorization decision response and is used by:
- PDP sidecars to decide if a sync is needed (skip if hash matches)
- Audit trail (which policy version was used for this decision)
- Dashboard (display which policy is currently active)

---

## TLS — Gateway MITM

The HTTPS gateway uses **rustls** (memory-safe TLS in Rust) with no unsafe code in the TLS path:

- Supports TLS 1.2 and 1.3
- Certificate generation: **rcgen** (RSA-2048 or ECDSA-P256)
- On-the-fly certs for each proxied hostname
- CA keypair generated at startup, stored in memory only (regenerated on restart)

For production CA trust, agents should be configured to trust the gateway's CA certificate explicitly (not disable verification entirely).
