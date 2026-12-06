# Data Flow

> **⚠️ STALENESS (2026-06-18):** Legacy pre-R22 document. It traces only the `:7070` gateway/forward-proxy flow; there are now **three** distinct enforcement planes (SDK in-process, the R22 LLM reverse proxy on `:7081`, and the endpoint/MITM plane) with separate auth models — `:7081` (R22, repointed LLM base URL) is distinct from `:7070` (forward proxy). For the current authoritative flow read [`AGENTUM_ENGINE.md`](AGENTUM_ENGINE.md) §8 and [`SYSTEM_MAP.md`](SYSTEM_MAP.md). Latency figures here are either scrubbed (see below) or cite [`PDP_LATENCY_BASELINE.md`](PDP_LATENCY_BASELINE.md) — use that doc for numbers. Retained as legacy reference.

This document traces the exact path of a request through Agentum — from an AI agent making an HTTP call, through the gateway's auth/authz/audit pipeline, to the final upstream response or denial.

---

## 1. Agent HTTP Request Flow (via HTTPS Gateway)

The most important flow: an AI agent making an external API call.

```
AI Agent (Python/TypeScript/Rust)
    │
    │  HTTP request to upstream (e.g. api.openai.com)
    │  Proxy: http://localhost:7070
    ▼
┌────────────────────────────────────────────────────────────┐
│                   HTTPS Gateway :7070                       │
│                                                             │
│  1. TLS INTERCEPTION                                        │
│     ├─ Accept TCP connection from agent                     │
│     ├─ SNI inspection: extract target hostname              │
│     ├─ Generate on-the-fly cert (rcgen) for hostname        │
│     ├─ Present cert to agent (agent trusts local CA)        │
│     └─ Open upstream TLS connection to real server          │
│                                                             │
│  2. HTTP PARSING (single-pass, httparse + memchr/SIMD)     │
│     ├─ Parse method, path, headers                          │
│     ├─ Extract Authorization header (Bearer token)          │
│     ├─ Extract X-Agent-ID header (if present)               │
│     └─ (single-pass parse; for measured latency see          │
│        PDP_LATENCY_BASELINE.md — old "~100ns" figure scrubbed) │
│                                                             │
│  3. TUNNEL MEMOIZATION CHECK (TunnelMemo)                   │
│     ├─ Key: (agent_id, method, path) triple hash            │
│     ├─ If hit AND same policy generation: SKIP steps 4-6    │
│     └─ If miss or stale: proceed to full evaluation         │
│                                                             │
│  4. AUTHENTICATION (agentum-authn)                          │
│     ├─ Extract JWT from Authorization: Bearer <token>       │
│     ├─ Lookup agent's Ed25519 public key (cached, DashMap)  │
│     ├─ Verify JWT signature (EdDSA or HS256)                │
│     ├─ Check XOR8 bloom filter for revoked JTI              │
│     │    └─ If in bloom filter: deny 401                    │
│     ├─ Verify token expiry, audience, issuer                │
│     └─ Extract agent_id, session_id from claims             │
│                                                             │
│  5. AUTHORIZATION (agentum-authz → Cedar engine)            │
│     ├─ Build Cedar request:                                 │
│     │    principal: Agentum::Agent::"<agent_id>"           │
│     │    action:    Agentum::Action::"<method.host>"       │
│     │    resource:  Agentum::Resource::"<host>"            │
│     ├─ Load agent's PolicySet from ArcSwap (lock-free)      │
│     ├─ Check per-tunnel memo cache (papaya HashMap)         │
│     │    └─ Cache hit: return cached decision (~50ns)       │
│     ├─ Cedar evaluation: is_authorized()                    │
│     │    └─ ~<1ms (typically ~100µs for simple policies)    │
│     ├─ If HITL required:                                    │
│     │    ├─ Create approval_request in PostgreSQL           │
│     │    ├─ Emit SSE event to dashboard                     │
│     │    ├─ Block until approved/denied or timeout          │
│     │    └─ If denied: return 403                           │
│     └─ If denied: return 403 Forbidden                      │
│                                                             │
│  6. DATA CLASSIFICATION (agentum-authz → Aho-Corasick)      │
│     ├─ Scan response body for PII/PHI patterns:             │
│     │    SSN: \d{3}-\d{2}-\d{4}                            │
│     │    Credit card: Luhn-valid 13-16 digit numbers        │
│     │    Email: RFC 5322 pattern                            │
│     │    API keys: common patterns (sk-..., pk_..., etc.)   │
│     ├─ If found: replace with [REDACTED]                    │
│     ├─ Adaptive sampling: after 1000 clean responses,       │
│     │    sample 1-in-1000 (reduces CPU for clean traffic)   │
│     └─ Record data_classes in audit event                   │
│                                                             │
│  7. AUDIT LOGGING (agentum-audit → FlightRecorder)          │
│     ├─ Build AuditEvent struct (all decision fields)        │
│     ├─ Push to async channel (non-blocking, zero latency)   │
│     ├─ Background worker batches and writes to:             │
│     │    ├─ PostgreSQL (always)                             │
│     │    └─ ClickHouse (if configured)                      │
│     └─ DLQ for failed writes (visible in dashboard)         │
│                                                             │
│  8. FORWARD / DENY                                          │
│     ├─ If allow: forward request to upstream via            │
│     │    UpstreamPool (32 idle connections/host, reused)    │
│     └─ If deny: return 403 with reason in body              │
└────────────────────────────────────────────────────────────┘
    │
    ▼
Upstream API (api.openai.com, etc.)
    │
    ▼
Response returned to agent
```

---

## 2. Dashboard Request Flow

When an operator uses the Next.js dashboard:

```
Browser (React 19 + TanStack Query)
    │
    │  Fetch /api/v1/agents (via /api proxy route in Next.js)
    ▼
┌────────────────────────────────────────────┐
│        Next.js Edge Middleware             │
│                                             │
│  1. Verify session JWT (jose library)       │
│     └─ If invalid/expired: redirect /login  │
│                                             │
│  2. Build X-Agentum-Operator header:        │
│     payload = email|role|tenant_id|window   │
│     window = unix_ts / 300 (5-min window)  │
│     hmac = HMAC-SHA256(payload, secret)     │
│     header = payload.hmac_hex              │
│                                             │
│  3. Forward to Rust API with header:        │
│     GET http://agentum:7071/api/v1/agents   │
│     X-Agentum-Operator: <signed header>     │
└────────────────────────────────────────────┘
    │
    ▼
┌────────────────────────────────────────────┐
│        Rust API :7071 (Axum)               │
│                                             │
│  1. Middleware: verify X-Agentum-Operator   │
│     ├─ Split payload + HMAC                 │
│     ├─ Recompute HMAC with server secret    │
│     ├─ timing-safe compare                  │
│     ├─ Check window is current ± 1          │
│     └─ If invalid: 401 Unauthorized         │
│                                             │
│  2. Extract operator context:               │
│     email, role, tenant_id                  │
│                                             │
│  3. Route to handler (agents.rs)            │
│     ├─ Apply tenant_id filter to SQL        │
│     ├─ Apply RBAC: role must be ≥ viewer    │
│     └─ Query PostgreSQL                     │
│                                             │
│  4. Return JSON response                    │
└────────────────────────────────────────────┘
    │
    ▼
Next.js proxy returns JSON to browser
    │
    ▼
TanStack Query caches response (staleTime: 3000ms)
    │
    ▼
React component re-renders with data
```

---

## 3. Local PDP Authorization Flow

When an agent uses the local PDP sidecar instead of the gateway:

```
Agent code (same process or localhost)
    │
    │  POST http://localhost:7080/v1/authorize
    │  {"action": "http.get", "resource": "api.openai.com"}
    ▼
┌────────────────────────────────────────────────────────┐
│              Local PDP Sidecar :7080                    │
│                                                         │
│  1. Load policy snapshot (ArcSwap, lock-free read)      │
│     └─ If no policy: return deny, reason="no policy"    │
│                                                         │
│  2. Load current cache generation (AtomicU64, Acquire)  │
│                                                         │
│  3. Compute cache key (AHash u64):                      │
│     hash(len(principal) + principal +                   │
│          len(action)    + action    +                   │
│          len(resource)  + resource)                     │
│                                                         │
│  4. Lookup in papaya::HashMap (lock-free, epoch-based)  │
│     ├─ HIT (generation matches): return cached decision │
│     │    └─ ~50ns total latency                         │
│     └─ MISS: proceed to Cedar evaluation                │
│                                                         │
│  5. Parse Cedar entities:                               │
│     principal = Agentum::Agent::"<agent_id>"           │
│     action    = Agentum::Action::"<action>"            │
│     resource  = Agentum::Resource::"<resource>"        │
│                                                         │
│  6. Cedar evaluation:                                   │
│     is_authorized(&request, &policy_set, &entities)     │
│     └─ ~17 µs p50 (1-rule), ~73 µs p50 (50-rule);       │
│       laptop measurement, varies by hardware. See       │
│       PDP_LATENCY_BASELINE.md.                          │
│                                                         │
│  7. Cache insert:                                       │
│     ├─ If at capacity (4096): evict stale-gen entry     │
│     └─ Insert with current generation stamp            │
│                                                         │
│  8. Return AuthzResult:                                 │
│     {"decision":"allow","rule_id":"p1","latency_us":52} │
└────────────────────────────────────────────────────────┘

Background sync loop (every 60s by default):
    │
    │  GET http://agentum:7071/api/v1/policies/{agent_id}
    │  X-Agentum-Operator: <HMAC-signed header>
    ▼
┌────────────────────────────────────────────┐
│  PolicySyncer.fetch_policy()               │
│  ├─ If policy changed (different hash):    │
│  │    ├─ Bump generation counter (Release) │
│  │    └─ ArcSwap: store new PolicySet      │
│  └─ If unchanged: skip (no-op)             │
└────────────────────────────────────────────┘
```

---

## 4. Kill Switch Flow

How an emergency kill switch propagates in <3 seconds:

```
Operator clicks "Kill Agent" in dashboard
    │
    ▼
POST /api/v1/agents/{id}/kill
    │
    ▼
┌────────────────────────────────────────────┐
│  agents.rs handler                         │
│  ├─ Update agent status → Decommissioned   │
│  ├─ Revoke all active sessions (JTIs)      │
│  │    ├─ Insert JTIs into revocation_blocklist │
│  │    └─ Publish to Redis pub/sub channel   │
│  ├─ Terminate all ScyllaDB session records  │
│  └─ Create AuditEvent: kill_switch_engaged  │
└────────────────────────────────────────────┘
    │
    ▼ Redis pub/sub
┌────────────────────────────────────────────┐
│  All gateway instances subscribe            │
│  ├─ Receive revocation notification         │
│  ├─ Update in-memory XOR8 bloom filter      │
│  │    (add all revoked JTIs)               │
│  └─ Update in-process agent status cache   │
└────────────────────────────────────────────┘
    │
    ▼ <3 seconds
All future requests from this agent → 401 Unauthorized
All in-flight requests: complete (not interrupted mid-flight)
```

---

## 5. HITL Approval Flow

When a Cedar policy requires human approval for a high-risk action:

```
Agent makes request that triggers HITL gate
    │
    ▼
Gateway evaluates Cedar policy
    │
    ├─ Policy: "require HITL for Agentum::Action::delete.*"
    │
    ▼
┌────────────────────────────────────────────┐
│  HITL Gate (agentum-authz/hitl.rs)         │
│  ├─ Create approval_request in PostgreSQL   │
│  ├─ Set status = pending                    │
│  ├─ Set timeout = 5 minutes (configurable) │
│  └─ Block current request goroutine         │
└────────────────────────────────────────────┘
    │                       │
    │ SSE event              │ Gateway waits
    ▼                       │ (up to timeout)
Dashboard /hitl page        │
    ├─ SSE stream receives   │
    │  new approval request  │
    ├─ Operator sees request: │
    │  agent, action,        │
    │  resource, context     │
    ├─ Operator clicks       │
    │  Approve or Deny       │
    └─ POST /hitl/{id}/decide│
                             │
    ▼                       ▼
Update approval_request status
    │
    ├─ If approved: unblock gateway → forward request
    └─ If denied:   return 403 Forbidden to agent
                    with human-provided reason
```

---

## 6. Audit Write Flow

The audit system is designed to add **zero latency** to the hot path:

```
Request handler (gateway or API)
    │
    │  flight_recorder.record(event)  ← non-blocking, ~50ns
    ▼
┌────────────────────────────────────────────┐
│  FlightRecorder (agentum-audit)            │
│  ├─ tokio::sync::mpsc channel              │
│  │    capacity: 10,000 events              │
│  └─ If channel full: drop (logged as warn) │
└────────────────────────────────────────────┘
    │
    │ Background worker (separate Tokio task)
    ▼
┌────────────────────────────────────────────┐
│  Batch accumulate (up to 500 events or 1s) │
│  ├─ Write batch to PostgreSQL              │
│  │    INSERT INTO audit_events (batch)     │
│  └─ Write batch to ClickHouse (if conf.)   │
│       INSERT INTO audit_events (batch)     │
│                                             │
│  On error:                                  │
│  ├─ Retry 3 times with backoff             │
│  └─ On persistent failure: dead-letter     │
│       queue (visible in dashboard /alerts) │
└────────────────────────────────────────────┘
```

---

## 7. Agent Registration Flow

```
POST /api/v1/agents
    │
    ▼
┌────────────────────────────────────────────┐
│  agents.rs handler                         │
│  ├─ Validate request (name, email, etc.)   │
│  ├─ Generate Ed25519 keypair (ring crate)  │
│  │    Public key:  stored in agents table  │
│  │    Private key: encrypted with          │
│  │    AES-256-GCM(ENCRYPTION_KEY_HEX)      │
│  │    and stored in agents table           │
│  ├─ Create agent record in PostgreSQL       │
│  ├─ Create default Cedar policy file        │
│  │    policies/cedar/{agent_id}.cedar      │
│  ├─ Create AuditEvent: agent_registered    │
│  └─ Return agent_id + public_key_pem       │
└────────────────────────────────────────────┘
```

---

## Latency Budget Summary

| Component | Typical Latency | Notes |
|---|---|---|
| TLS handshake | ~10ms (first) / 0 (resumed) | Session resumption eliminates most cost |
| HTTP parsing (SIMD) | ~100–200ns | memchr/httparse single-pass |
| Tunnel memo cache hit | ~50ns | Lock-free papaya lookup |
| JWT verification | ~50–100µs | Ed25519 verify + bloom filter check |
| Cedar evaluation | <1ms target | ~17 µs p50 / ~25 µs p99 (1-rule cache miss); ~73 µs p50 / ~124 µs p99 (50-rule realistic). Laptop measurement, varies by hardware. See [PDP_LATENCY_BASELINE.md](./PDP_LATENCY_BASELINE.md). |
| PII scanning | ~100µs–1ms | Aho-Corasick; skipped after sampling threshold |
| Audit write | ~0ns (async) | Non-blocking channel push |
| Upstream forward | Network dependent | Connection reuse from pool |
