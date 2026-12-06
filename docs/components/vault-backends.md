# Vault Backends

The Agentum vault supports multiple secret storage backends. All backends implement the same interface — the stored credential is AES-256-GCM encrypted before being handed to any backend.

---

## Available Backends

| Backend | Status | Description |
|---|---|---|
| `static` | ✅ Stable | Default — encrypted values stored in PostgreSQL |
| `aws` | ⚠️ Stub | AWS Secrets Manager |
| `azure` | ⚠️ Stub | Azure Key Vault |
| `hashicorp` | ⚠️ Stub | HashiCorp Vault |

---

## Static Backend (Default)

The static backend stores encrypted credential values directly in the PostgreSQL `credentials` table. This is the default and requires no additional configuration.

**How it works:**
1. Operator stores credential: `POST /vault/credentials` with plaintext `value`
2. API encrypts `value` with AES-256-GCM using `AGENTUM_ENCRYPTION_KEY_HEX`
3. Encrypted ciphertext stored in `credentials.encrypted_value`
4. When agent requests a lease: API decrypts and returns plaintext value

**Encryption details:**
- Algorithm: AES-256-GCM (authenticated encryption)
- Key: 32-byte key from `AGENTUM_ENCRYPTION_KEY_HEX`
- Nonce: 12 bytes, randomly generated per encryption
- Format: `nonce || ciphertext || tag` (all base64-encoded)

**Suitable for:** Development, small deployments, environments without cloud secret managers.

**Limitation:** Secret key `AGENTUM_ENCRYPTION_KEY_HEX` must be securely managed. If it's compromised, all credentials are compromised. Rotate by re-encrypting all values with a new key.

---

## AWS Secrets Manager (Stub)

The AWS backend stores credentials in AWS Secrets Manager and retrieves them on lease issuance.

**Status:** Stub — interface is defined but needs real AWS credentials for testing.

**Configuration (when implemented):**
```env
AGENTUM_VAULT_BACKEND=aws
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
```

**Planned flow:**
1. Store credential: Create secret in AWS Secrets Manager, store only the ARN in PostgreSQL
2. Issue lease: Retrieve secret from Secrets Manager, return value
3. Rotation: Trigger AWS automatic rotation

---

## Azure Key Vault (Stub)

**Status:** Stub.

**Configuration (when implemented):**
```env
AGENTUM_VAULT_BACKEND=azure
AZURE_VAULT_URL=https://myvault.vault.azure.net/
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
AZURE_TENANT_ID=...
```

---

## HashiCorp Vault (Stub)

**Status:** Stub.

**Configuration (when implemented):**
```env
AGENTUM_VAULT_BACKEND=hashicorp
VAULT_ADDR=http://vault:8200
VAULT_TOKEN=...
VAULT_PATH=secret/agentum/
```

---

## Implementing a Custom Backend

The vault backend trait (defined in `agentum-vault/src/lib.rs`):

```rust
#[async_trait]
pub trait SecretBackend: Send + Sync {
    /// Store a new credential. Returns the backend-specific reference ID.
    async fn store(&self, agent_id: &str, value: &str) -> anyhow::Result<String>;

    /// Retrieve a credential value by backend reference ID.
    async fn retrieve(&self, backend_ref: &str) -> anyhow::Result<String>;

    /// Delete a credential from the backend.
    async fn delete(&self, backend_ref: &str) -> anyhow::Result<()>;
}
```

Add your implementation to `agentum-vault/src/` and register it in the backend factory.

---

## Lease Tracker

Regardless of backend, credential leases are tracked in the `credential_leases` table:

```sql
-- Active leases expire automatically when expires_at < now()
-- A background job runs periodically to mark expired leases as status='expired'
-- Leases can be revoked early via POST /vault/leases/{id}/revoke
```

The **LeaseTracker** (`agentum-vault/src/lease_tracker.rs`) handles:
- Recording new leases at issuance
- Updating lease status on revocation
- Background cleanup of expired leases
- Generating `vault.lease_expired` audit events

---

## Security Considerations

1. **Key rotation:** If you rotate `AGENTUM_ENCRYPTION_KEY_HEX`, you must re-encrypt all credentials stored in the static backend. There is no built-in migration tool yet — this requires a manual script.

2. **Least privilege:** Issue leases with the shortest TTL that satisfies the use case. 1-hour leases are better than 24-hour leases.

3. **Revoke on compromise:** If you suspect a credential is compromised, revoke its leases immediately via `POST /vault/leases/{id}/revoke`.

4. **Audit trail:** All vault operations are audited. Review `GET /audit?event_type=vault.*` regularly.

5. **Do not store JWT tokens as credentials:** JWTs have their own revocation mechanism. Store only long-lived API keys, database passwords, and similar secrets in the vault.
