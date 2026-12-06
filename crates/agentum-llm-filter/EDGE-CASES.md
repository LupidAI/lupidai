# Agentum Endpoint Binary — Edge Cases, Attack Vectors & Mitigations

## Architecture: Local Endpoint Binary

```
AI Agent Process
    |
    v
[Agentum Local Binary]
    |-- Intercepts all outbound HTTPS (eBPF/iptables/transparent proxy)
    |-- TLS MITM: decrypt -> inspect -> re-encrypt
    |-- Request:  PII scan, prompt extraction
    |-- Response: Tool call parse -> Cedar policy eval -> strip blocked
    |-- Local PDP: Cedar engine in-memory, policies fetched from gateway
    |-- Audit: buffer locally, ship to gateway async
    |
    v
Corporate DLP / EDR (if present)
    |
    v
LLM API (Anthropic / OpenAI / any provider)
```

---

## A. Binary Self-Protection

| # | Edge Case | Likelihood | Impact | Status |
|---|-----------|-----------|--------|--------|
| A1 | Agent kills binary (SIGKILL) | Common | DoS (orphaned iptables rules block all HTTPS) | **FIXED** — `cleanup_orphaned_rules()` on startup, eBPF survives process death |
| A2 | Agent modifies binary on disk | Rare (needs same UID) | Full bypass after restart | Mitigated: run as different UID, install with root:0755 |
| A3 | Agent ptrace/debugger attaches | Common (same UID) | Full bypass, secret theft | **FIXED** — `harden_process()` sets `PR_SET_DUMPABLE=0` at startup |
| A4 | Agent modifies Cedar policy files | Common (same UID) | Policy bypass | Mitigated: signed policy bundles (task #11), root-owned policy dir |
| A5 | Binary crashes mid-SSE-stream | Rare | Partial tool call delivered | Mitigated: tool calls buffered until complete before forwarding |
| A6 | Binary OOM under load | Common under heavy load | Process crash | Mitigated: bounded buffer pools, DashMap caps advisable |
| A7 | Binary upgrade while agents active | Common | Temp connection failures | Mitigated: SO_REUSEPORT allows overlap, systemd socket activation |

### Mitigations implemented

```rust
// Called at startup before loading any secrets:
harden_process();
// PR_SET_DUMPABLE = 0    → blocks ptrace, /proc/pid/mem, core dumps
// PR_SET_NO_NEW_PRIVS = 1 → blocks privilege escalation

// Called at startup before installing new rules:
cleanup_orphaned_rules(agent_uid, transparent_port);
// Removes stale iptables REDIRECT + QUIC DROP rules from previous crash
```

---

## B. Network Bypass Attacks

| # | Edge Case | Likelihood | Impact | Status |
|---|-----------|-----------|--------|--------|
| B1 | Agent unsets HTTPS_PROXY | Common | Full bypass (explicit proxy only) | **FIXED** — eBPF/iptables enforce at kernel level |
| B2 | Agent connects to raw IP (no DNS) | Common | Full bypass (explicit proxy only) | **FIXED** — cgroup hooks intercept all connect() |
| B3 | Agent uses IPv6 (AAAA records) | Common | Full bypass (IPv4 only) | **FIXED** — `cgroup/connect6` hook + `ip6tables` |
| B4 | Agent uses HTTP/3 (QUIC/UDP) | Common | Complete bypass | **FIXED** — UDP/443 DROP rules block QUIC |
| B5 | Agent uses non-443 ports (8443, etc.) | Common (self-hosted) | Full bypass | Configurable port list needed (task #10) |
| B6 | Agent uses DNS-over-HTTPS | Rare | Minimal (connections still intercepted) | Acceptable risk |
| B7 | Agent connects via Unix socket to local proxy | Rare | Full bypass if forwarder outside cgroup | Mitigate: restrict agent's socket creation |
| B8 | Agent child process escapes cgroup | Rare (needs privileges) | Full bypass for child | Mitigated: iptables UID rules as second tier |
| B9 | Agent uses io_uring (bypasses eBPF on old kernels) | Rare today | Full bypass on kernel < 5.19 | Mitigated: require kernel >= 5.19 or iptables tier |
| B10 | Agent makes raw syscalls (bypasses libc) | Rare | No impact — eBPF hooks at kernel level | Already resilient |

### QUIC blocking (implemented)

```
iptables  -A OUTPUT -m owner --uid-owner <uid> -p udp --dport 443 -j DROP
ip6tables -A OUTPUT -m owner --uid-owner <uid> -p udp --dport 443 -j DROP
```

Agent's HTTP client falls back to HTTP/2 over TCP, which IS intercepted.

---

## C. TLS/Certificate Issues

| # | Edge Case | Likelihood | Impact | Status |
|---|-----------|-----------|--------|--------|
| C1 | Agent uses cert pinning | Common for some SDKs | Fail-closed (agent can't connect) | Inject Agentum CA via SSL_CERT_FILE env var |
| C2 | Agent uses mTLS (client certs) | Rare for public LLM APIs | Fail-closed (upstream rejects) | Forward client cert to upstream (not yet impl) |
| C3 | Agent uses TLS-PSK | Theoretical | Connection failure | Not supported, document as limitation |
| C4 | Agent checks HSTS | N/A (non-browser) | None | No action needed |
| C5 | Agent checks CT logs | Rare | Fail-closed | Negligible risk |
| C6 | HTTP/2 stream multiplexing | Common | Policy applied wrong | **OK** — enforced per-stream via h1_to_h2_request |

---

## D. Policy/PDP Edge Cases

| # | Edge Case | Likelihood | Impact | Status |
|---|-----------|-----------|--------|--------|
| D1 | Policy fetch fails (gateway unreachable) | Common | Stale policies | Mitigate: on-disk cache + max staleness threshold |
| D2 | Stale policies (hours old) | Common during outages | Policy bypass | Mitigate: 30-60s poll, push via WebSocket, JWT expiry |
| D3 | Policy race (changes mid-request) | Rare | Single request slips through | Acceptable: window is ~100ms |
| D4 | Policy too large for memory | Rare | OOM | Set max policy count limit |
| D5 | Cedar evaluation hangs | Rare | Latency spike | Add 50ms timeout to evaluate() |
| D6 | Clock skew | Rare | JWT expiry miscalculation | eBPF uses CLOCK_MONOTONIC (immune), JWT needs NTP |

### Local PDP workflow (task #11)

```
[Startup]
  Load policies from disk (last-known-good cache)
  
[Every 30 seconds]
  GET /api/policy-bundle?agent_id=X&version=Y
  Verify HMAC signature
  If changed: hot-swap PolicySet via ArcSwap (lockless)
  Write to disk as cache
  
[On policy fetch failure]
  Continue with cached policies
  If cache age > max_policy_age: switch to deny-all
  Alert: "policy sync failed, using stale cache"
  
[On request]
  Check Cedar decision cache (~200ns hit)
  On miss: full Cedar eval (~0.5ms)
  Never blocks on network I/O — all evaluation is in-memory
```

---

## E. EDR/DLP Coexistence

| # | Product | Conflict | Status |
|---|---------|----------|--------|
| E1 | CrowdStrike Falcon | May chain own cgroup BPF hooks | Use more specific child cgroup, test in staging |
| E2 | SentinelOne | Kernel module may block eBPF loading | Graceful fallback to iptables tier |
| E3 | Zscaler Client Connector | Own iptables REDIRECT rules | Use eBPF tier (fires before iptables) + upstream_proxy chaining |
| E4 | Netskope Client | Own MITM CA + proxy | **FIXED** — `build_root_store()` loads OS trust store (Netskope CA) |
| E5 | Microsoft Defender ATP | Flags eBPF loading as suspicious | Whitelist Agentum binary hash in Defender |
| E6 | Carbon Black | Blocks unsigned eBPF programs | Sign BPF ELF, whitelist in CB |
| E7 | Double MITM (Agentum + DLP) | Certificate trust chain breaks | **FIXED** — `upstream_proxy` + `rustls-native-certs` |
| E8 | DLP memory scanning | False positive alerts on decrypted data | Whitelist Agentum PID in DLP agent |
| E9 | Firewall blocks gateway | Policy fetch fails | Local disk cache + staleness threshold |

### How Agentum coexists with ANY security product

```
1. eBPF hooks fire BEFORE iptables → orthogonal to DLP iptables rules
2. OS trust store loaded → trusts any corporate CA (Zscaler, Netskope, etc.)
3. HTTP CONNECT chaining → routes through corporate proxy seamlessly
4. Graceful fallback → if eBPF fails (EDR blocks it), iptables tier activates
5. If iptables also fails → explicit proxy mode with logging
6. Process hardening → anti-ptrace, anti-kill, separate UID
```

---

## F. Environment-Specific

| # | Environment | Enforcement Available | Notes |
|---|-------------|----------------------|-------|
| F1 | Docker | eBPF (with --cap-add BPF,NET_ADMIN) or explicit proxy | Mount /sys/fs/cgroup rw |
| F2 | Kubernetes | eBPF sidecar or NetworkPolicy + explicit proxy | Helm chart needed |
| F3 | WSL2 | iptables (kernel 5.15+) or explicit proxy | eBPF may work on recent WSL2 |
| F4 | macOS | Explicit proxy only | Network Extension for kernel enforcement |
| F5 | Windows | Explicit proxy only | WFP callout driver for kernel enforcement |
| F6 | Rootless containers | Explicit proxy only | No CAP_NET_ADMIN |
| F7 | SELinux enforcing | eBPF may be blocked | Provide semodule policy |
| F8 | AppArmor | eBPF may be blocked | Provide AppArmor profile |
| F9 | Multi-user machine | UID-scoped iptables per agent | Each agent needs unique UID |

### Deployment matrix

| Environment | Tier 1 (eBPF) | Tier 2 (iptables) | Tier 3 (proxy env) | Recommendation |
|-------------|:---:|:---:|:---:|----------------|
| Bare metal Linux | YES | YES | YES | eBPF |
| Docker (privileged) | YES | YES | YES | eBPF |
| Docker (rootless) | NO | NO | YES | Explicit proxy |
| Kubernetes | YES (sidecar) | YES (initContainer) | YES | eBPF sidecar |
| WSL2 | MAYBE | YES | YES | iptables |
| macOS | NO | NO | YES | Explicit proxy + pf rules |
| Windows | NO | NO | YES | Explicit proxy + WFP |

---

## G. Data Integrity

| # | Edge Case | Likelihood | Impact | Status |
|---|-----------|-----------|--------|--------|
| G1 | Response > available memory | Common (multimodal) | OOM crash | Bounded buffer pools, stream large responses |
| G2 | Chunked transfer encoding | Common | Missed tool calls | **OK** — hyper handles chunking transparently |
| G3 | gzip/brotli compressed response | Common | Complete content inspection bypass | **FIXED** — `strip_accept_encoding()` on LLM requests |
| G4 | Base64-encoded PII in tool args | Common | PII passes through classifier | Known limitation, document |
| G5 | Unicode normalization in tool names | Rare | False allow/deny | Strip zero-width chars, require ASCII tool names |
| G6 | JSON duplicate keys | Rare | Inconsistent parsing | serde_json uses last-value-wins consistently |
| G7 | Malformed SSE | Rare | Missed events | Graceful: forward raw on parse failure |

### Accept-Encoding stripping (implemented)

```
Agent sends:
  POST /v1/messages HTTP/1.1
  Accept-Encoding: gzip, br
  ...

Agentum strips the header before forwarding to upstream:
  POST /v1/messages HTTP/1.1
  ...

Upstream returns uncompressed JSON → content inspection works.
Agent receives uncompressed response → still valid, slightly larger.
```

---

## Critical Fixes Applied This Session

| Fix | Attack Prevented | Code Location |
|-----|-----------------|---------------|
| QUIC/HTTP3 DROP rules | UDP port 443 bypass | `net_enforce.rs` — iptables/ip6tables UDP DROP |
| Accept-Encoding stripping | Compressed response bypass | `proxy.rs:strip_accept_encoding()` |
| PR_SET_DUMPABLE=0 | ptrace/debugger attach | `net_enforce.rs:harden_process()` |
| PR_SET_NO_NEW_PRIVS=1 | Privilege escalation | `net_enforce.rs:harden_process()` |
| Orphaned iptables cleanup | DoS after crash | `net_enforce.rs:cleanup_orphaned_rules()` |
| Observe mode audit | Tool calls invisible in observe mode | `proxy.rs:llm_filter_non_streaming_body()` |
| SSE observe mode parsing | Streaming tool calls invisible | `proxy.rs:llm_filter_sse_stream_impl()` |
| server_tool_use parsing | web_search/code_exec unfiltered | `response.rs`, `rewriter.rs`, `sse.rs` |
| mcp_tool_use parsing | MCP tools unfiltered | `response.rs`, `rewriter.rs`, `sse.rs` |
| OpenAI Responses API (12 types) | computer_call/mcp_call/etc unfiltered | `response.rs`, `rewriter.rs` |
| Deprecated function_call field | Old SDK tool calls unfiltered | `response.rs` |
| Paired result block removal | Incoherent response after rewrite | `rewriter.rs` |
| Path-based detection | New providers undetected | `provider.rs` |
| Request body confirmation | False positives on non-LLM APIs | `provider.rs:confirm_llm_request()` |
| Cedar two-gate enforcement | Gate 2 never called | `proxy.rs` — full `evaluate_tool_calls()` with Cedar |
| OS trust store loading | DLP CA cert rejection | `proxy.rs:build_root_store()` |

---

## Remaining Tasks

| Priority | Task | Status |
|----------|------|--------|
| P1 | Configurable intercepted ports (not just 443) | Pending (#10) |
| P1 | Signed policy bundle sync from gateway | Pending (#11) |
| P2 | OpenAI Responses API SSE streaming handler | Not started |
| P2 | macOS pf rules / Network Extension | Not started |
| P2 | Windows WFP integration | Not started |
| P3 | seccomp-bpf profile for agent process | Not started |
| P3 | BPF program pinning to bpffs | Not started |
