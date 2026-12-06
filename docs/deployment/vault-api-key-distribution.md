# Vault-Based API Key Distribution

## Why This Matters

Without Vault-based API key distribution, agents on macOS and Windows can bypass
the Agentum proxy by calling LLM APIs directly with personal API keys. This is
the #1 enforcement gap on non-Linux platforms.

```
Traditional (agent has direct API key):
  Agent -> [HTTPS_PROXY] -> Agentum Proxy -> LLM API  <- governed
  Agent -> [unset HTTPS_PROXY] -> LLM API directly   <- UNGOVERNED

Agentum Vault model (agent has NO API key):
  Agent -> Agentum Proxy -> [proxy injects real key] -> LLM API  <- governed
  Agent -> [unset HTTPS_PROXY] -> LLM API directly   <- FAILS: no key
```

## Setup

### 1. Store API Keys in Vault

Use the Agentum dashboard or API to store your organization's LLM API keys:

```bash
curl -X POST http://localhost:7071/api/v1/vault/credentials \
  -H "X-Api-Key: your-operator-key" \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id": "your-agent-id",
    "service_name": "openai",
    "cred_type": "api_key",
    "value": "sk-your-real-openai-key"
  }'
```

### 2. Launch Agents with Vault Secrets

```bash
agentum-shield run \
  --gateway http://localhost:7071 \
  --name "research-bot" \
  --purpose "Literature review" \
  --api-key "operator-key" \
  --vault-secret OPENAI_API_KEY=secret/openai \
  --vault-secret ANTHROPIC_API_KEY=secret/anthropic \
  -- python agent.py
```

The launcher:
1. Issues a short-lived lease for each `--vault-secret` entry
2. Injects `OPENAI_API_KEY=agentum://SECRET/<lease_id>` into the child env
3. The proxy resolves the placeholder to the real key before forwarding upstream

### 3. Enterprise Deployment Recommendations

- **Revoke personal API keys** -- Developers should not have direct LLM API keys
- **Use Vault for all credential distribution** -- Even for non-LLM APIs
- **Enable force-non-streaming** for governance-critical deployments
- **Combine with Linux netns** for strongest enforcement (bypass-impossible)

## How It Works

```
+-------------------------------------------------------------+
| Agent Process                                               |
| OPENAI_API_KEY=agentum://SECRET/lease-abc123                |
|                                                             |
| Makes request:                                              |
|   POST https://api.openai.com/v1/chat/completions          |
|   Authorization: Bearer agentum://SECRET/lease-abc123       |
+----------------------+--------------------------------------+
                       |
                       v
+--------------------------------------------------------------+
| Agentum Gateway Proxy (:7070)                                |
|                                                              |
| 1. Detect agentum:// placeholder in Authorization header     |
| 2. Look up lease-abc123 in vault (in-memory, O(1))           |
| 3. Replace placeholder with real API key (sk-real-key...)    |
| 4. Forward to api.openai.com with real key                   |
| 5. Audit: record that agent used openai credential           |
+--------------------------------------------------------------+
```

## Security Model

| Property | Vault Model | Direct Key Model |
|----------|-------------|------------------|
| Agent sees real key | No | Yes |
| Proxy bypass works | No (no key) | Yes (has key) |
| Key rotation | Automatic (lease expiry) | Manual |
| Audit trail | Per-request | None |
| Revocation | Immediate (lease revoke) | Impossible without rotation |
