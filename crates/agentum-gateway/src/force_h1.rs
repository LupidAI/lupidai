//! Operator knob: force HTTP/1.1 bytes-passthrough for listed upstream hosts.
//!
//! Some upstreams misbehave when the gateway translates a client H1.1 request
//! into an H2 multiplexed request and forwards it (TLS fingerprint differences,
//! anti-bot 308 self-redirects, picky load balancers). Operators can pin those
//! hosts to the H1.1 bytes-passthrough path — same path used for
//! WebSocket-capable hosts — bypassing ALPN H2 promotion entirely.
//!
//! Loaded once at gateway startup from `AGENTUM__GATEWAY_FORCE_H1_HOSTS`
//! (comma-separated). Entries starting with `.` suffix-match; otherwise
//! exact-match. Case-insensitive. Mirrors the syntax of
//! `AGENTUM__LLM_DOMAINS_EXTRA` so operators learn one shape for both.

#[derive(Debug, Clone, Default)]
pub struct ForceH1Hosts {
    exact: Vec<String>,
    suffix: Vec<String>,
}

impl ForceH1Hosts {
    pub fn parse(input: &str) -> Self {
        let mut exact = Vec::new();
        let mut suffix = Vec::new();
        for raw in input.split(',') {
            let t = raw.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            if t.starts_with('.') {
                suffix.push(t);
            } else {
                exact.push(t);
            }
        }
        Self { exact, suffix }
    }

    pub fn from_env() -> Self {
        match std::env::var("AGENTUM__GATEWAY_FORCE_H1_HOSTS") {
            Ok(v) => Self::parse(&v),
            Err(_) => Self::default(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.suffix.is_empty()
    }

    /// Case-insensitive: returns true if `host` matches any configured exact
    /// hostname or any leading-dot suffix.
    pub fn matches(&self, host: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let h = host.to_ascii_lowercase();
        for e in &self.exact {
            if h == *e {
                return true;
            }
        }
        for s in &self.suffix {
            if h.ends_with(s) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_splits_exact_and_suffix() {
        let f = ForceH1Hosts::parse("api.firecrawl.dev, .corp.example , ,foo.bar");
        assert_eq!(f.exact, vec!["api.firecrawl.dev", "foo.bar"]);
        assert_eq!(f.suffix, vec![".corp.example"]);
    }

    #[test]
    fn empty_input_is_empty() {
        let f = ForceH1Hosts::parse("");
        assert!(f.is_empty());
        assert!(!f.matches("anything"));
    }

    #[test]
    fn exact_match_case_insensitive() {
        let f = ForceH1Hosts::parse("api.firecrawl.dev");
        assert!(f.matches("api.firecrawl.dev"));
        assert!(f.matches("API.FIRECRAWL.DEV"));
        assert!(!f.matches("firecrawl.dev"));
        assert!(!f.matches("api.firecrawl.dev.evil.com"));
    }

    #[test]
    fn suffix_match_requires_leading_dot() {
        let f = ForceH1Hosts::parse(".firecrawl.dev");
        assert!(f.matches("api.firecrawl.dev"));
        assert!(f.matches("mcp.firecrawl.dev"));
        assert!(!f.matches("firecrawl.dev")); // no leading dot to match against
        assert!(!f.matches("api.firecrawl.dev.evil.com"));
    }

    #[test]
    fn default_matches_nothing() {
        let f = ForceH1Hosts::default();
        assert!(!f.matches("api.firecrawl.dev"));
        assert!(!f.matches("anything.example"));
    }
}
