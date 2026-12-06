//! LLM API domain matching for selective MITM.
//!
//! The gateway proxy uses this to decide whether to MITM a CONNECT tunnel
//! (LLM domains — full inspection, tool filtering, credential resolution)
//! or blind-tunnel it (everything else — zero overhead, no CA cert needed).
//!
//! # Design — layered detection
//!
//! Keeping every LLM provider's hostname hardcoded is a losing game.
//! New vendors ship weekly (Vercel AI Gateway, OpenRouter, Cerebras,
//! LiteLLM proxies, Fireworks, Hyperbolic, Groq-compatible gateways,
//! every enterprise that puts their own FQDN in front of any of the
//! above). Instead of one monolithic static list, detection is layered:
//!
//!  1. **Canonical seed** (this file) — the small set of hyperscaler +
//!     popular OpenAI-compatible hosts that ship with the binary. Keeps
//!     fresh installs working without any config.
//!  2. **Operator extensions** via `AGENTUM__LLM_DOMAINS_EXTRA` env var
//!     or config file. Comma-separated list of additional hosts /
//!     suffixes. This is how OpenRouter, Vercel AI Gateway, corporate
//!     self-hosted endpoints, and custom LiteLLM proxies get covered
//!     today.
//!  3. **Dynamic catalog** (future — tracks with the deferred policy-
//!     bundle-signing work) — the central gateway publishes a signed
//!     catalog of LLM providers; agents fetch it at startup and on
//!     heartbeat version mismatch.
//!  4. **Body-shape auto-detect post-MITM** (future) — after TLS
//!     handshake, if the first request is `/v1/chat/completions` or
//!     `/v1/messages` with a recognizable tool schema, confirm it's
//!     LLM; else downgrade to blind-tunnel. Catches the long tail.
//!
//! The seed list is intentionally small so reading it tells you
//! exactly what's covered out of the box. Everything else is
//! operator-configurable via `is_llm_domain_with_extras`.

/// Canonical seed of LLM API hostnames bundled with the binary.
/// Keep this SHORT — operators add the rest via
/// `AGENTUM__LLM_DOMAINS_EXTRA`. Additions here need a corresponding
/// provider mapping in `agentum_llm_filter::provider` (path-based,
/// already generic) or `tool_filter::detect_provider` (host-based).
const DEFAULT_LLM_DOMAINS: &[&str] = &[
    // Hyperscaler + established providers
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "chatgpt.com", // Codex CLI with ChatGPT auth uses wss://chatgpt.com
    "claude.ai",   // Claude Code endpoint agent (MITM classification for endpoint plane)
    // OpenAI-compatible providers (all speak /v1/chat/completions)
    "api.groq.com",     // Groq (LPU inference)
    "api.mistral.ai",   // Mistral AI
    "api.together.xyz", // Together AI
    "api.fireworks.ai", // Fireworks AI
    // Aggregators / proxies
    "openrouter.ai", // OpenRouter (multi-provider aggregator)
    // Native non-OpenAI-compatible providers
    "api.cohere.com", // Cohere (native + OpenAI-compat endpoint)
    // DeepSeek — OpenAI-compatible `/v1/chat/completions` PLUS an
    // Anthropic-compatible `/anthropic/v1/messages` endpoint (ONPREM
    // Task 2 / SRE agent onboarding).
    "api.deepseek.com",
];

/// Canonical seed of wildcard suffixes (wildcarded subdomains).
const DEFAULT_LLM_SUFFIXES: &[&str] = &[
    ".openai.azure.com",
    ".bedrock-runtime.amazonaws.com",
    "-aiplatform.googleapis.com",
    ".cohere.com", // covers api.cohere.com + future subdomains (e.g. inference.cohere.com)
];

/// Canonical seed of `(prefix, suffix)` pairs for hosts whose wildcard
/// sits in the *middle* of the FQDN — the suffix list above can only
/// express trailing wildcards. Example: AWS Bedrock's runtime endpoint
/// is region-pinned as `bedrock-runtime.<region>.amazonaws.com`
/// (`bedrock-runtime.us-east-1.amazonaws.com`,
/// `bedrock-runtime.eu-west-1.amazonaws.com`, ...). A bare
/// `.amazonaws.com` suffix would over-match (S3, EC2, every AWS
/// service), and the existing `.bedrock-runtime.amazonaws.com` suffix
/// only fires for hypothetical `*.bedrock-runtime.amazonaws.com`
/// hosts that don't exist in the real AWS endpoint shape. The
/// `(prefix, suffix)` form expresses the actual pattern exactly.
const DEFAULT_LLM_HOST_PATTERNS: &[(&str, &str)] = &[
    // AWS Bedrock InvokeModel / Converse / ConverseStream endpoints.
    ("bedrock-runtime.", ".amazonaws.com"),
];

/// Operator-supplied extensions loaded once from config/env at startup.
/// Two shapes share the same list because the matcher tests both
/// exact-equal and ends-with on every entry — simpler semantics than a
/// separate list per shape.
#[derive(Debug, Clone, Default)]
pub struct LlmDomainExtras {
    /// Exact hostnames that should be MITM'd.
    /// Example: `api.openrouter.ai`, `llm-gw.corp.internal`, `api.groq.com`.
    pub exact: Vec<String>,
    /// Suffix patterns (no leading `*`; use `.openrouter.ai` to match
    /// `foo.openrouter.ai`). Example: `.litellm.corp`.
    pub suffix: Vec<String>,
}

impl LlmDomainExtras {
    /// Parse from a comma-separated string. Entries starting with `.`
    /// are suffix-matched; otherwise exact-matched. Ignores empty
    /// entries and normalizes to lower-case.
    ///
    /// Example:
    /// ```
    /// # use agentum_llm_domains::LlmDomainExtras;
    /// let e = LlmDomainExtras::parse("api.openrouter.ai,.vercel-ai.app, ,api.groq.com");
    /// assert_eq!(e.exact, vec!["api.openrouter.ai", "api.groq.com"]);
    /// assert_eq!(e.suffix, vec![".vercel-ai.app"]);
    /// ```
    pub fn parse(input: &str) -> Self {
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        for raw in input.split(',') {
            let t = raw.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            if let Some(stripped) = t.strip_prefix('.') {
                // Store with the leading `.` so the matcher can use
                // `ends_with` without re-prepending.
                let _ = stripped; // just validating
                suffix.push(t);
            } else {
                exact.push(t);
            }
        }
        Self { exact, suffix }
    }

    /// Load from the canonical env var + optional colon-separated file path.
    /// File format: one domain/suffix per line, `#` comments supported,
    /// blank lines ignored.
    pub fn from_env_and_file() -> Self {
        let mut combined = String::new();
        if let Ok(env) = std::env::var("AGENTUM__LLM_DOMAINS_EXTRA") {
            combined.push_str(&env);
        }
        if let Ok(path) = std::env::var("AGENTUM__LLM_DOMAINS_EXTRA_FILE") {
            if let Ok(contents) = std::fs::read_to_string(&path) {
                for line in contents.lines() {
                    let l = line.split('#').next().unwrap_or("").trim();
                    if l.is_empty() {
                        continue;
                    }
                    if !combined.is_empty() {
                        combined.push(',');
                    }
                    combined.push_str(l);
                }
            }
        }
        Self::parse(&combined)
    }
}

/// Legacy entry point — uses only the canonical seed. Prefer
/// `is_llm_domain_with_extras` in hot paths so operator-supplied
/// hosts get covered.
#[inline]
pub fn is_llm_domain(host: &str) -> bool {
    is_llm_domain_with_extras(host, &LlmDomainExtras::default())
}

/// Check if a hostname is an LLM API domain that should be MITM'd.
///
/// Returns `true` for domains where we need to inspect request/response
/// content (tool filtering, credential resolution, audit). Returns
/// `false` for everything else (blind TCP tunnel, zero overhead).
///
/// Precedence:
///   1. canonical seed exact hostname
///   2. canonical seed suffix match (e.g. `*.openai.azure.com`)
///   3. operator extension exact hostname
///   4. operator extension suffix match
///
/// Case-insensitive on every comparison.
pub fn is_llm_domain_with_extras(host: &str, extras: &LlmDomainExtras) -> bool {
    let host_lower = host.to_ascii_lowercase();

    for domain in DEFAULT_LLM_DOMAINS {
        if host_lower == *domain {
            return true;
        }
    }
    for suffix in DEFAULT_LLM_SUFFIXES {
        if host_lower.ends_with(suffix) {
            return true;
        }
    }
    for (prefix, suffix) in DEFAULT_LLM_HOST_PATTERNS {
        // Require non-empty middle segment so `bedrock-runtime.amazonaws.com`
        // (no region) does NOT match — only real region-pinned hosts like
        // `bedrock-runtime.us-east-1.amazonaws.com` should fire.
        if host_lower.starts_with(prefix)
            && host_lower.ends_with(suffix)
            && host_lower.len() > prefix.len() + suffix.len()
        {
            return true;
        }
    }
    for domain in &extras.exact {
        if host_lower == *domain {
            return true;
        }
    }
    for suffix in &extras.suffix {
        if host_lower.ends_with(suffix) {
            return true;
        }
    }
    false
}

/// Generate a PAC (Proxy Auto-Configuration) file that routes LLM API traffic
/// through the local proxy and sends everything else DIRECT.
///
/// This is a secondary fallback for apps that honor PAC files (browsers, some
/// desktop apps) but not `HTTPS_PROXY` env vars. The primary mechanism is
/// system-wide `HTTPS_PROXY` set by the Shield daemon.
pub fn generate_pac(proxy_port: u16) -> String {
    let domain_checks: String = DEFAULT_LLM_DOMAINS
        .iter()
        .map(|d| format!(r#"    if (dnsDomainIs(host, "{d}")) return proxy;"#))
        .collect::<Vec<_>>()
        .join("\n");

    let suffix_checks: String = DEFAULT_LLM_SUFFIXES
        .iter()
        .map(|s| {
            // Convert ".openai.azure.com" → "*.openai.azure.com" for shExpMatch
            let pattern = format!("*{s}");
            format!(r#"    if (shExpMatch(host, "{pattern}")) return proxy;"#)
        })
        .collect::<Vec<_>>()
        .join("\n");

    let pattern_checks: String = DEFAULT_LLM_HOST_PATTERNS
        .iter()
        .map(|(prefix, suffix)| {
            // (prefix, suffix) → "<prefix>*<suffix>" for shExpMatch.
            // Example: ("bedrock-runtime.", ".amazonaws.com")
            //   → "bedrock-runtime.*.amazonaws.com"
            let pattern = format!("{prefix}*{suffix}");
            format!(r#"    if (shExpMatch(host, "{pattern}")) return proxy;"#)
        })
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"// Agentum PAC file — routes only LLM API traffic through proxy.
// Everything else goes DIRECT (zero overhead).
function FindProxyForURL(url, host) {{
    var proxy = "PROXY 127.0.0.1:{proxy_port}";
{domain_checks}
{suffix_checks}
{pattern_checks}
    return "DIRECT";
}}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openai_is_llm() {
        assert!(is_llm_domain("api.openai.com"));
    }

    #[test]
    fn anthropic_is_llm() {
        assert!(is_llm_domain("api.anthropic.com"));
    }

    #[test]
    fn google_is_llm() {
        assert!(is_llm_domain("generativelanguage.googleapis.com"));
    }

    #[test]
    fn claude_ai_is_llm() {
        // Claude Code endpoint agent — seeded for endpoint-plane MITM classification.
        assert!(is_llm_domain("claude.ai"));
    }

    #[test]
    fn deepseek_is_llm() {
        // ONPREM Task 2: DeepSeek serves both an OpenAI-compatible and
        // an Anthropic-compatible (`/anthropic/v1/messages`) endpoint.
        assert!(is_llm_domain("api.deepseek.com"));
    }

    #[test]
    fn azure_openai_wildcard() {
        assert!(is_llm_domain("my-deployment.openai.azure.com"));
        assert!(is_llm_domain("contoso.openai.azure.com"));
    }

    #[test]
    fn github_is_not_llm() {
        assert!(!is_llm_domain("github.com"));
    }

    #[test]
    fn npm_is_not_llm() {
        assert!(!is_llm_domain("registry.npmjs.org"));
    }

    #[test]
    fn google_search_is_not_llm() {
        assert!(!is_llm_domain("www.google.com"));
    }

    #[test]
    fn case_insensitive() {
        assert!(is_llm_domain("API.OPENAI.COM"));
        assert!(is_llm_domain("Api.Anthropic.Com"));
    }

    #[test]
    fn empty_host() {
        assert!(!is_llm_domain(""));
    }

    #[test]
    fn localhost_not_llm() {
        assert!(!is_llm_domain("localhost"));
        assert!(!is_llm_domain("127.0.0.1"));
    }

    // ── PAC generation tests ─────────────────────────────────────────────

    #[test]
    fn pac_contains_proxy_directive() {
        let pac = generate_pac(7070);
        assert!(pac.contains("PROXY 127.0.0.1:7070"));
        assert!(pac.contains("DIRECT"));
    }

    #[test]
    fn pac_contains_all_llm_domains() {
        let pac = generate_pac(7070);
        for domain in DEFAULT_LLM_DOMAINS {
            assert!(pac.contains(domain), "PAC missing domain: {domain}");
        }
    }

    #[test]
    fn pac_contains_azure_wildcard() {
        let pac = generate_pac(7070);
        assert!(pac.contains("*.openai.azure.com"));
    }

    #[test]
    fn pac_uses_configured_port() {
        let pac = generate_pac(9999);
        assert!(pac.contains("PROXY 127.0.0.1:9999"));
        assert!(!pac.contains("7070"));
    }

    #[test]
    fn pac_is_valid_javascript() {
        let pac = generate_pac(7070);
        assert!(pac.starts_with("//"));
        assert!(pac.contains("function FindProxyForURL"));
        assert!(pac.contains("return \"DIRECT\""));
    }

    // ── Operator extension tests ────────────────────────────────────────

    #[test]
    fn extras_parse_splits_exact_and_suffix() {
        let e = LlmDomainExtras::parse(
            "api.openrouter.ai, .vercel-ai.app ,llm-gw.corp.internal,,.litellm.corp",
        );
        assert_eq!(e.exact, vec!["api.openrouter.ai", "llm-gw.corp.internal"]);
        assert_eq!(e.suffix, vec![".vercel-ai.app", ".litellm.corp"]);
    }

    #[test]
    fn extras_parse_handles_empty_input() {
        let e = LlmDomainExtras::parse("");
        assert!(e.exact.is_empty());
        assert!(e.suffix.is_empty());
    }

    #[test]
    fn extras_exact_match_fires_mitm() {
        // Use a host that is NOT in the canonical seed so this test isolates
        // operator-extension exact-match semantics. (`openrouter.ai` became a
        // canonical seed entry in OPEN-26, so its parent domain would now match
        // via the seed regardless of extras.)
        let e = LlmDomainExtras::parse("api.example-gw.internal");
        assert!(is_llm_domain_with_extras("api.example-gw.internal", &e));
        assert!(is_llm_domain_with_extras("API.EXAMPLE-GW.INTERNAL", &e)); // case-insensitive
        assert!(!is_llm_domain_with_extras("example-gw.internal", &e)); // no wildcard
        assert!(!is_llm_domain_with_extras(
            "api.example-gw.internal.evil.com",
            &e
        ));
    }

    #[test]
    fn extras_suffix_match_fires_mitm() {
        let e = LlmDomainExtras::parse(".vercel-ai.app");
        assert!(is_llm_domain_with_extras("foo.vercel-ai.app", &e));
        assert!(is_llm_domain_with_extras("deep.sub.vercel-ai.app", &e));
        assert!(!is_llm_domain_with_extras("vercel-ai.app", &e)); // no leading dot → no match
        assert!(!is_llm_domain_with_extras("foo.vercel-ai.app.evil.com", &e));
    }

    #[test]
    fn extras_never_override_canonical() {
        // Seed list stays authoritative — operators can only ADD, never
        // remove or re-classify canonical hosts.
        let empty = LlmDomainExtras::default();
        assert!(is_llm_domain_with_extras("api.openai.com", &empty));
        let with_others = LlmDomainExtras::parse("api.openrouter.ai");
        assert!(is_llm_domain_with_extras("api.openai.com", &with_others));
    }

    // Two tests below both mutate process-wide environment variables that
    // `from_env_and_file` reads *together*; running them in parallel
    // produces a flaky merge where one test's set value leaks into the
    // other. Serialize on a shared mutex so the guard's Drop enforces
    // cleanup ordering. (Fixed in P.1a during the crate extraction from
    // agentum-gateway — the original module had the same race but it
    // was hidden by different scheduling in that binary.)
    static ENV_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn extras_from_env_var() {
        let _g = ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        std::env::remove_var("AGENTUM__LLM_DOMAINS_EXTRA_FILE");
        std::env::set_var(
            "AGENTUM__LLM_DOMAINS_EXTRA",
            "api.openrouter.ai,.custom.corp",
        );
        let e = LlmDomainExtras::from_env_and_file();
        std::env::remove_var("AGENTUM__LLM_DOMAINS_EXTRA");
        assert_eq!(e.exact, vec!["api.openrouter.ai"]);
        assert_eq!(e.suffix, vec![".custom.corp"]);
    }

    #[test]
    fn extras_from_file_ignores_comments_and_blanks() {
        let _g = ENV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            tmp.path(),
            "# comment\n\
             api.openrouter.ai\n\
             \n\
             .vercel-ai.app  # inline comment\n\
             # another comment\n",
        )
        .unwrap();
        std::env::remove_var("AGENTUM__LLM_DOMAINS_EXTRA");
        std::env::set_var("AGENTUM__LLM_DOMAINS_EXTRA_FILE", tmp.path());
        let e = LlmDomainExtras::from_env_and_file();
        std::env::remove_var("AGENTUM__LLM_DOMAINS_EXTRA_FILE");
        assert_eq!(e.exact, vec!["api.openrouter.ai"]);
        assert_eq!(e.suffix, vec![".vercel-ai.app"]);
    }
}
