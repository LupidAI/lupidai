//! Per-destination TLS inspection policy.
//!
//! - `Passthrough` (default): peek TLS ClientHello for SNI, validate
//!   destination, splice raw TCP to upstream. End-to-end TLS between
//!   client and real provider. Works with bundled-rustls agents that
//!   reject any MITM cert.
//! - `Mitm`: terminate TLS with our CA and run Gate-3. Requires the
//!   client to trust the Agentum CA (works for Node/Python fleets).
//! - `OptinMitm`: try MITM; fall back to passthrough when the client
//!   rejects the cert. Currently wires the enum variant but treats it
//!   like `Passthrough` at the decision gate.
//!
//! The control surface is env-var driven so operators can rollout
//! without touching central.

use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionMode {
    Passthrough,
    Mitm,
    OptinMitm,
}

#[derive(Debug, Clone)]
pub struct InspectionPolicy {
    default: InspectionMode,
    /// Hosts explicitly opted into MITM. Exact-suffix match on SNI:
    /// `openai.com` matches `api.openai.com` but NOT `fake-openai.com`.
    mitm_hosts: HashSet<String>,
}

impl InspectionPolicy {
    pub fn new(default: InspectionMode, mitm_hosts: impl IntoIterator<Item = String>) -> Self {
        Self {
            default,
            mitm_hosts: mitm_hosts
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        }
    }

    /// Load from environment.
    ///
    /// - `AGENTUM__INSPECTION_MODE = mitm | passthrough | optin_mitm`
    ///   (**default `mitm`**).
    /// - `AGENTUM__INSPECTION_MITM_HOSTS = "foo.example.com,..."` —
    ///   comma-separated operator overrides that force MITM regardless
    ///   of mode (used for explicit allow-listing inside an
    ///   `optin_mitm` rollout, or to flag specific suffixes that bare-IP
    ///   handshake fingerprinting would otherwise route to passthrough).
    ///
    /// **No hardcoded LLM host catalog.**
    /// The LLM ecosystem ships new vendors weekly — OpenAI/Anthropic
    /// API-compatible aggregators (OpenRouter, Groq, Together.ai,
    /// Fireworks, Cerebras, Hyperbolic, Mistral, DeepSeek, X.ai, …),
    /// self-hosted gateways (vLLM, LiteLLM, Ollama-front), AWS Bedrock
    /// custom endpoints, Vercel AI Gateway, and any enterprise that puts
    /// their own FQDN in front of those. A static allowlist will always
    /// miss the long tail and silently fail-OPEN on traffic that *is* an
    /// LLM call.
    ///
    /// The architectural fix: MITM everything (universal-interception
    /// rule). Classification happens AFTER the TLS handshake based on
    /// body shape (`/v1/chat/completions`, `/v1/messages`, SSE
    /// `event: message_*`, MCP framing, …) — work that already happens
    /// inside `agentum-mitm-core` + `agentum-llm-filter`. Hosts that
    /// turn out not to be LLM traffic pass through unmodified by the
    /// downstream body filter; we pay one TLS handshake per connection
    /// for universal coverage.
    ///
    /// Bare-IP SNIs still passthrough (existing pinning-handshake
    /// guard in `resolve()` — Codex device-sign, browser-style pinned
    /// chains, etc. — handled separately because their failure mode is
    /// a handshake reject, not body-shape divergence).
    pub fn from_env() -> Self {
        let default = match std::env::var("AGENTUM__INSPECTION_MODE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "passthrough" => InspectionMode::Passthrough,
            "optin_mitm" | "optin-mitm" | "optinmitm" => InspectionMode::OptinMitm,
            // Default + "mitm" + anything unrecognized → MITM-first.
            _ => InspectionMode::Mitm,
        };
        let mitm_hosts = std::env::var("AGENTUM__INSPECTION_MITM_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>();
        Self::new(default, mitm_hosts)
    }

    /// Resolve mode for a host. Explicit mitm-list membership ALWAYS
    /// promotes to `Mitm` — that's the operator's explicit "inspect this"
    /// declaration, regardless of the default. Hosts outside the list
    /// follow the configured default (Passthrough → passthrough, Mitm →
    /// Mitm, OptinMitm → passthrough since nothing opted-in).
    ///
    /// Bare IP SNIs (no DNS hostname) are forced to Passthrough unless the
    /// operator put the literal IP in the mitm_hosts list. Connecting by
    /// IP almost always means the client has its own trust store / cert
    /// pinning (Codex OAuth flows hit Cloudflare by IP, browsers pin
    /// chatgpt.com to specific cert chains, etc.). MITM-ing those would
    /// fail the TLS handshake and break the client; passthrough lets the
    /// connection succeed without us in the middle.
    pub fn resolve(&self, host: &str) -> InspectionMode {
        let host_lc = host.trim().to_ascii_lowercase();
        let matches_mitm_list = self
            .mitm_hosts
            .iter()
            .any(|needle| host_lc == *needle || host_lc.ends_with(&format!(".{needle}")));
        if matches_mitm_list {
            return InspectionMode::Mitm;
        }
        if is_bare_ip(&host_lc) {
            return InspectionMode::Passthrough;
        }
        match self.default {
            InspectionMode::OptinMitm => InspectionMode::Passthrough,
            other => other,
        }
    }

    pub fn default_mode(&self) -> InspectionMode {
        self.default
    }
}

impl Default for InspectionPolicy {
    /// Matches `from_env()` with no env set — MITM-by-default. The
    /// LLM ecosystem is too long-tail to enumerate (OpenAI/Anthropic-
    /// compatible aggregators, self-hosted gateways, enterprise FQDNs
    /// fronting the official providers, …), so universal interception is
    /// the safe default. Body-shape classification downstream decides
    /// whether to actually filter.
    fn default() -> Self {
        Self::new(InspectionMode::Mitm, std::iter::empty::<String>())
    }
}

/// True when `host` parses as a bare IPv4 or IPv6 address. IPv6 forms
/// surrounded by `[...]` (URL bracket form) are stripped before parsing
/// so SNIs sent verbatim from a CONNECT line still match.
fn is_bare_ip(host: &str) -> bool {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mode_is_mitm() {
        // Out-of-the-box `Default` is MITM-by-default. No host catalog.
        // Every non-IP host resolves to Mitm; body-shape classification
        // decides later whether the connection is actually an LLM call.
        let p = InspectionPolicy::default();
        assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
        assert_eq!(p.resolve("api.anthropic.com"), InspectionMode::Mitm);
        assert_eq!(p.resolve("api.openrouter.ai"), InspectionMode::Mitm);
        assert_eq!(
            p.resolve("some-enterprise-llm.acme.corp"),
            InspectionMode::Mitm
        );
        // Bare IPs still pass through (pinned-handshake guard).
        assert_eq!(p.resolve("104.18.41.241"), InspectionMode::Passthrough);
    }

    #[test]
    fn explicit_mitm_list_upgrades_passthrough_default() {
        let p = InspectionPolicy::new(InspectionMode::Passthrough, ["api.openai.com".into()]);
        assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
        assert_eq!(p.resolve("api.anthropic.com"), InspectionMode::Passthrough);
    }

    #[test]
    fn suffix_match_covers_subdomains_but_not_prefix_spoofs() {
        let p = InspectionPolicy::new(InspectionMode::Passthrough, ["openai.com".into()]);
        assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
        assert_eq!(p.resolve("openai.com"), InspectionMode::Mitm);
        assert_eq!(
            p.resolve("api.fake-openai.com"),
            InspectionMode::Passthrough
        );
    }

    #[test]
    fn bare_ip_sni_forced_to_passthrough_under_default_mitm() {
        // Codex device-sign and other clients with cert pinning frequently
        // hit Cloudflare by IP; MITM-ing those breaks TLS handshake and
        // the OAuth flow with it. Even when default is Mitm, bare IPs go
        // passthrough.
        let p = InspectionPolicy::new(InspectionMode::Mitm, std::iter::empty());
        assert_eq!(p.resolve("104.18.41.241"), InspectionMode::Passthrough);
        assert_eq!(p.resolve("2607:6bc0::10"), InspectionMode::Passthrough);
        // Hostnames are unaffected.
        assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
    }

    #[test]
    fn explicit_ip_mitm_list_overrides_passthrough_heuristic() {
        // If an operator EXPLICITLY puts an IP in the mitm list, honor it.
        let p = InspectionPolicy::new(InspectionMode::Passthrough, ["104.18.41.241".into()]);
        assert_eq!(p.resolve("104.18.41.241"), InspectionMode::Mitm);
    }

    #[test]
    fn optin_mitm_not_in_list_is_passthrough() {
        // OptinMitm without any allowlisted hosts → nothing opts in →
        // passthrough. Previously the main loop fell through to
        // passthrough anyway but logged a confusing "not yet implemented"
        // warn. Now the resolution is explicit.
        let p = InspectionPolicy::new(InspectionMode::OptinMitm, std::iter::empty());
        assert_eq!(p.resolve("api.anthropic.com"), InspectionMode::Passthrough);
    }

    #[test]
    fn optin_mitm_with_allowlist_hit_is_mitm() {
        let p = InspectionPolicy::new(InspectionMode::OptinMitm, ["api.anthropic.com".into()]);
        assert_eq!(p.resolve("api.anthropic.com"), InspectionMode::Mitm);
        // Non-allowlisted hosts still pass through.
        assert_eq!(p.resolve("api.openai.com"), InspectionMode::Passthrough);
    }

    #[test]
    fn case_insensitive_host_matching() {
        let p = InspectionPolicy::new(InspectionMode::Passthrough, ["API.OpenAI.com".into()]);
        assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
    }

    // ── from_env() is MITM-by-default ───────────────────────────────

    /// Process-wide env vars; serialize on a shared mutex so concurrent
    /// tests in this module don't see each other's writes.
    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_env<F: FnOnce()>(vars: &[(&str, Option<&str>)], f: F) {
        let _g = ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let saved: Vec<(String, Option<String>)> = vars
            .iter()
            .map(|(k, _)| (k.to_string(), std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
        f();
        for (k, prev) in saved {
            match prev {
                Some(val) => std::env::set_var(&k, val),
                None => std::env::remove_var(&k),
            }
        }
    }

    #[test]
    fn from_env_with_no_vars_is_mitm() {
        // With no env set, MITM-by-default. Every hostname (random
        // LLM-compatible aggregator, enterprise FQDN, anything) MITMs.
        // No hardcoded catalog — the long tail of OpenAI/Anthropic-
        // compatible third-party vendors makes any allowlist wrong.
        with_env(
            &[
                ("AGENTUM__INSPECTION_MODE", None),
                ("AGENTUM__INSPECTION_MITM_HOSTS", None),
            ],
            || {
                let p = InspectionPolicy::from_env();
                assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
                assert_eq!(p.resolve("api.anthropic.com"), InspectionMode::Mitm);
                assert_eq!(p.resolve("api.openrouter.ai"), InspectionMode::Mitm);
                assert_eq!(
                    p.resolve("inference.acme-corp.example"),
                    InspectionMode::Mitm
                );
                // github.com etc. also MITM — body-shape filter downstream
                // is responsible for deciding it's not LLM traffic.
                assert_eq!(p.resolve("github.com"), InspectionMode::Mitm);
                // Bare IPs continue to passthrough (handshake-pin guard).
                assert_eq!(p.resolve("104.18.41.241"), InspectionMode::Passthrough);
            },
        );
    }

    #[test]
    fn from_env_passthrough_mode_is_opt_in_only() {
        // Operators who explicitly want passthrough-default (advisory
        // rollout, troubleshooting) get exactly that. The operator can
        // still force MITM on specific hosts via MITM_HOSTS.
        with_env(
            &[
                ("AGENTUM__INSPECTION_MODE", Some("passthrough")),
                ("AGENTUM__INSPECTION_MITM_HOSTS", Some("api.openai.com")),
            ],
            || {
                let p = InspectionPolicy::from_env();
                assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
                assert_eq!(p.resolve("api.anthropic.com"), InspectionMode::Passthrough);
                assert_eq!(p.resolve("github.com"), InspectionMode::Passthrough);
            },
        );
    }

    #[test]
    fn from_env_unrecognized_mode_falls_back_to_mitm() {
        // Typos / future modes / empty values all fail safe to MITM-by-
        // default rather than silently fail-OPEN to passthrough.
        with_env(
            &[
                ("AGENTUM__INSPECTION_MODE", Some("nonsense")),
                ("AGENTUM__INSPECTION_MITM_HOSTS", None),
            ],
            || {
                let p = InspectionPolicy::from_env();
                assert_eq!(p.resolve("api.openai.com"), InspectionMode::Mitm);
                assert_eq!(p.resolve("github.com"), InspectionMode::Mitm);
            },
        );
    }
}
