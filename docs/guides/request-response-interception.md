# Request / response interception — how to get it today

**Context:** the user requirement is *universal* visibility into LLM request + response bodies (so Gate 3 can fire on tool-call arguments, so "blocked by administrator" can be injected into tool results, so audit can record full context). This doc describes the **three working workarounds** Agentum ships today, honestly mapped to the agents they cover, plus the one case (bundled-rustls) that requires the P.2 sprint to solve universally.

---

## TL;DR — which workaround for which agent

| Agent | TLS library | Works today via | Body visibility |
|---|---|---|---|
| Claude Code | Node + system-root fallback via `NODE_EXTRA_CA_CERTS` | **Tier 2 — CA-MITM** | ✅ full |
| Cursor | Electron / Node | **Tier 2 — CA-MITM** | ✅ full |
| Roo Code (VS Code ext) | Node inside VS Code | **Tier 2 — CA-MITM** | ✅ full |
| Aider | Python `requests` / `httpx` via `SSL_CERT_FILE` | **Tier 2 — CA-MITM** | ✅ full |
| Continue.dev | Node / Python | **Tier 2 — CA-MITM** | ✅ full |
| LangChain (Python) | `requests` via `REQUESTS_CA_BUNDLE` | **Tier 2 — CA-MITM** | ✅ full |
| OpenAI Python SDK | `httpx` | **Tier 2 — CA-MITM** | ✅ full |
| Anthropic Python SDK | `httpx` | **Tier 2 — CA-MITM** | ✅ full |
| `curl` / `wget` | OpenSSL | **Tier 2 — CA-MITM** | ✅ full |
| Any Python `openai` / `anthropic` client | `httpx` | **Tier 2 — CA-MITM** OR **Tier 4 — BASE_URL** | ✅ full |
| **Codex CLI (v0.121+)** | **Rust + rustls + bundled webpki-roots** | **Tier 4 — BASE_URL redirect** | ✅ full |
| Future Rust-native agents (rustls+webpki-roots) | same | **Tier 4 — BASE_URL redirect** | ✅ full |
| Cursor CLI (rust-compiled subprocess) | same | **Tier 4 — BASE_URL redirect** | ✅ full |
| Pinned-cert mobile SDKs (rare on Linux) | any | **Tier 1 — SNI-level only** | ❌ destination-only |

**Summary:** every mainstream AI-coding agent in 2026 is covered by one of Tier 2 or Tier 4. There is no agent that today *requires* the P.2 uprobe path. P.2 is worth building for future-proofing and for the pinned-cert case, not because the demo can't ship without it.

---

## The four tiers

```
                   outbound :443 from any process on the host
                                    │
                 ┌──────────────────▼──────────────────┐
                 │  eBPF cgroup/connect4+6 (universal) │
                 │  redirect to 127.0.0.1:7073         │
                 └──────────────────┬──────────────────┘
                                    ▼
                 ┌────────────────────────────────────┐
                 │  agentum-shield-proxy :7073        │
                 │  peek TLS ClientHello → SNI        │
                 │  resolve InspectionPolicy          │
                 └─┬──────────┬────────────┬──────────┘
        Tier 1     │    Tier 2│    Tier 4 │
        Passthrough│     MITM │   Redirect│
                   ▼          ▼           ▼
              ┌─────────┐  ┌─────────┐  ┌─────────────────┐
              │ splice  │  │forward  │  │ agent reaches    │
              │ raw TCP │  │to local │  │ 127.0.0.1:17070 │
              │ to real │  │ gateway │  │ via $OPENAI_BASE │
              │ upstream│  │ :17070  │  │ → plaintext HTTP│
              │ end-2-end│  │         │  │ directly to our  │
              │ TLS     │  │ full    │  │ reverse-proxy    │
              │         │  │ MITM +  │  │                  │
              │         │  │ Gate3   │  │ full body +      │
              │ dest    │  │         │  │ Gate3            │
              │ only    │  │ full    │  │                  │
              │ audit   │  │ body    │  │ no TLS at all    │
              └─────────┘  └─────────┘  └─────────────────┘
                 Tier 1       Tier 2        Tier 4
         (any agent)    (trusts our CA)  (respects $BASE_URL)
```

### Tier 1 — SNI passthrough (shipped in P.1)

- **What it gives you:** destination-level audit. Who (cgroup/pid) connected to which SNI at what time; upstream IP; cgroup_id.
- **Body visibility:** NONE. The bytes travel end-to-end TLS between the client and the real provider.
- **Why it exists:** it's the only option that works for a client with a pinned cert chain. Without it, those clients either connect (with no audit) or fail to connect (no visibility + broken UX). Tier 1 gives you the *connection* record with zero impact on the TLS flow.
- **Use when:** client rejects every MITM cert; operator wants the "who talks to whom" log without risking breakage.

### Tier 2 — classic CA-MITM (shipped in `agentum-gateway` since day one)

- **What it gives you:** full request + response body visibility. Gate 1, 2, 3 all fire. "Blocked by administrator Agentum" notice injectable on Gate-3 deny. Every audit variant populated.
- **Prerequisite:** the client must trust Agentum's root CA. Install it into the OS trust store (`e2e-demo-install.sh` does this automatically on Arch / Debian / RHEL-family) and, for Node clients, export `NODE_EXTRA_CA_CERTS`; for Python `requests`, `REQUESTS_CA_BUNDLE` or `SSL_CERT_FILE`; curl inherits OS.
- **Who cooperates:** every agent in the "✅ full" row of the table above that isn't Codex.
- **Invocation:** opt this SNI into MITM by setting `AGENTUM__INSPECTION_MITM_HOSTS` — e.g.
  ```
  AGENTUM__INSPECTION_MITM_HOSTS=api.openai.com,api.anthropic.com,api.mistral.ai,api.groq.com
  ```
  The shield-proxy peeks SNI, sees a MITM match, forwards the TCP connection to the local `agentum-gateway` instance on `:17070`, which terminates TLS and runs the Gates. (The local forward lands in P.1a; right now shield-proxy logs the intent and falls through to passthrough for these.)

### Tier 3 — uprobe-based universal body capture (P.2, not yet shipped)

- **What it will give you:** full request + response body visibility against *any* client, including bundled-rustls, *without* CA trust. Attach eBPF uprobes to rustls's `ClientConnection::writer/reader` (and OpenSSL `SSL_write/read`, Go `crypto/tls`, etc.) to read plaintext in-process, before/after the library does AEAD.
- **What it won't give you:** inline response rewrite (you can BLOCK via RST, not silently replace the response body, without compile-time symbol stability). Gate-3 "block the call" works; Gate-3 "inject a notice" doesn't without additional work.
- **Effort:** 4–6 weeks. Nobody ships this for rustls in 2026 as a productized tool. This is the technical moat.
- **Tracked as:** task #53.

### Tier 4 — BASE_URL redirect (works **today**, universal, including Codex)

This is the workaround that directly answers *"intercept request+response universally — including Codex"*, in a way Tier 3 can't match until it ships.

**How it works:**
1. The operator sets env vars system-wide on the endpoint (via `/etc/profile.d/agentum-env.sh`):
   ```bash
   export OPENAI_BASE_URL="http://127.0.0.1:17070/v1"
   export OPENAI_API_KEY="agentum-vk-$(cat /var/lib/agentum/device.json | jq -r .device_id)"
   export ANTHROPIC_BASE_URL="http://127.0.0.1:17070"
   export ANTHROPIC_API_KEY="agentum-vk-..."
   # similar for Groq, Mistral, DeepSeek, Cohere, Gemini, Azure
   ```
2. Agents honor these env vars — **verified for Codex** (see its `codex-rs/core/src/config.rs` `ModelProviderInfo`), all OpenAI-SDK-based tools, Anthropic SDKs, LangChain, etc.
3. Agent speaks **plaintext HTTP** to `127.0.0.1:17070`. No TLS handshake, no CA trust, no bundled-rustls concern — it never did TLS to us.
4. `agentum-gateway` at `:17070` receives the plain HTTP request, runs Gate 1/2/3, opens its own outbound TLS to the real provider (`api.openai.com`) using the *operator's* real API key from the vault, streams back through the gates, returns to the agent.
5. The agent's "API key" (`agentum-vk-*`) is a **virtual key** minted per-device by central. The real provider key never leaves the gateway's secret store.

**What it gives you:**
- Full request body (Gate 3 fires on `bash pwd` with the same regex machinery).
- Full response body (Gate 3 injects "Blocked by administrator Agentum" into tool results).
- Works on Codex (bundled-rustls is irrelevant because there's no TLS to us).
- Works on every OpenAI-compatible and Anthropic-compatible client.
- No CA install required on the client side.
- No eBPF interception required for the cooperating agents (but eBPF stays active as a backstop: if a user-built "custom agent" ignores the env var and talks directly to `api.openai.com`, eBPF RSTs it and logs the attempt — genuine universality).

**What you trade:**
- Agent sees your provider's *base URL* set to localhost — visible in `env` or config. Not secret-material-level sensitive; the real provider key stays with the gateway.
- The virtual key's per-device scope means multi-tenant attribution needs the gateway to log `virtual_key → device_id` lookups centrally. That bookkeeping already exists in `agentum-audit`.
- Legal note for mark-and-replace: in enterprise deployments where the operator owns the real API keys, substituting credentials is within the TOS of OpenAI/Anthropic Enterprise (the operator IS the bound party). For BYO-key / multi-tenant SaaS this changes the attribution model. Documented.

### What "universal" actually means

A single tier doesn't give you universal. The **combination of Tier 1 + Tier 2 + Tier 4** does:

- Anything that respects `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` / `HTTPS_PROXY` → Tier 4 (full body).
- Anything that trusts the system CA → Tier 2 (full body).
- Anything that pins its trust chain AND ignores env vars → Tier 1 (destination-only), upgraded to Tier 3 (full body) when P.2 lands.

Codex is category 1 (respects `OPENAI_BASE_URL`). Claude Code / Python SDKs are category 2 or 1 (both work). There is no known 2026 AI-agent binary that fits category 3 today.

---

## How to turn this on — practical recipes

### Recipe A: endpoint that wants Tier 4 for everything (simplest, maximum coverage)

This is what `e2e-demo-install.sh` should do by default.

```bash
# /etc/profile.d/agentum-env.sh — written by e2e-demo-install.sh
if [ -f /var/lib/agentum/device.json ]; then
    DEVICE_ID=$(jq -r .device_id /var/lib/agentum/device.json)
    export OPENAI_BASE_URL="http://127.0.0.1:17070/v1"
    export OPENAI_API_KEY="agentum-vk-$DEVICE_ID"
    export ANTHROPIC_BASE_URL="http://127.0.0.1:17070"
    export ANTHROPIC_API_KEY="agentum-vk-$DEVICE_ID"
    export GROQ_BASE_URL="http://127.0.0.1:17070/v1"
    export MISTRAL_BASE_URL="http://127.0.0.1:17070/v1"
fi
```

Codex, Claude Code, Python SDKs — all land on `agentum-gateway:17070`, which applies the gates and forwards.

eBPF stays active: if a user-compiled agent tries to hit `api.openai.com` directly (ignoring env), the kernel redirects it to `:7073` → `agentum-shield-proxy` → either Tier 2 (if CA trusted and SNI opted-in) or Tier 1 (destination-only audit + RST if policy denies).

### Recipe B: endpoint that wants Tier 2 for Claude Code, Tier 4 for Codex

```bash
# /etc/profile.d/agentum-env.sh
# Tier 4 only for Codex specifically — it's the bundled-rustls outlier
# that can't use Tier 2. Everything else inherits system CA trust.
if [ "$(basename "$0" 2>/dev/null)" = "codex" ]; then
    export OPENAI_BASE_URL="http://127.0.0.1:17070/v1"
    export OPENAI_API_KEY="agentum-vk-$(cat /var/lib/agentum/device.json | jq -r .device_id)"
fi

# Tier 2: all other agents trust our CA via the existing profile.d/agentum-ca.sh
export NODE_EXTRA_CA_CERTS=/var/lib/agentum/certs/ca.crt
export SSL_CERT_FILE=/var/lib/agentum/certs/ca.crt
export REQUESTS_CA_BUNDLE=/var/lib/agentum/certs/ca.crt
```

And set:
```
AGENTUM__INSPECTION_MITM_HOSTS=api.openai.com,api.anthropic.com
```

### Recipe C: strict mode — Tier 4 only, refuse anything else

Set:
- `AGENTUM__INSPECTION_MODE=passthrough` (default)
- `AGENTUM__INSPECTION_MITM_HOSTS=` (empty)
- Above env vars for all providers

Then eBPF rules add a "deny-unless-via-gateway-cgroup" egress filter to `api.openai.com` and friends:
- Any process that honors `$OPENAI_BASE_URL` lands in the gateway cgroup → allowed.
- Any process that tries a direct connect to `api.openai.com` (malicious or mis-configured) → RST'd by eBPF, audit event emitted.

This is the true "universal, unbypassable, body-visible" mode. It's what Portkey/LiteLLM do, now available as a default Agentum configuration.

---

## What P.1 shipped vs. what's coming next

| Capability | Status |
|---|---|
| SNI-passthrough (Tier 1) | ✅ `agentum-shield-proxy` |
| CA-MITM (Tier 2) code in `agentum-gateway` | ✅ existing |
| Tier 2 dispatch from shield-proxy | ⚠️ P.1a (in-flight refactor) |
| BASE_URL reverse-proxy (Tier 4) route on gateway | ✅ `agentum-gateway` already accepts `/v1/chat/completions` POSTs; the install script needs the env-var writes — P.1a |
| eBPF deny-unless-via-gateway filter | ⚠️ P.1b — requires a gateway-process cgroup allowlist |
| uprobe Tier 3 | ⏳ P.2 (long horizon) |

## Operational guidance

1. **Default to Tier 4.** That's what `e2e-demo-install.sh` will do after P.1a lands. Set the env vars system-wide via `/etc/profile.d/agentum-env.sh`. The vast majority of agent traffic goes through the gateway's reverse-proxy path and you get full body visibility including for Codex.

2. **Turn on Tier 2 only if you specifically need it.** Only when you have agents that don't honor `OPENAI_BASE_URL` AND you have control over the CA trust chain. Tier 4 is strictly simpler.

3. **Keep Tier 1 (SNI passthrough) as the fallback.** With default `InspectionMode::Passthrough`, *any* direct-to-provider traffic that somehow escaped Tier 4 (user invoked an agent before sourcing `/etc/profile.d`, for example) still gets destination-level audit. No silent bypass.

4. **Don't wait for Tier 3 to ship.** The only case Tier 3 uniquely covers is a binary that: (a) uses bundled rustls, (b) ignores every `BASE_URL` env var, and (c) pins a specific cert. No 2026 AI agent fits all three. Tier 3 is future-proofing, not a blocker.

## References

- Research rationale: in-session researcher transcripts on bundled-rustls (pre-P.1)
- Architecture: `docs/architecture/LLM_INTERCEPTION.md` (to be updated after P.1a)
- Upstream industry pattern: Portkey virtual keys, LiteLLM proxy, Cloudflare AI Gateway — all use Tier 4 exclusively.
