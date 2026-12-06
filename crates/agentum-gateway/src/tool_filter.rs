//! LLM provider detection and the `force_non_streaming` request rewrite.
//!
//! R23 §8.1: the request-side tool-schema strip (`filter_request_tools`,
//! driven by the device `allowed_tools` / `blocked_tools` lists) is gone.
//! Which tool an agent may call is Cedar's to decide, on the response side
//! (`tool_authz`), where the tool call and its arguments are visible. The
//! model may now see a tool it cannot call; the call itself is stripped.

/// LLM API provider, detected from the upstream hostname.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LlmProvider {
    OpenAI,
    Anthropic,
    Google,
}

impl std::fmt::Display for LlmProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LlmProvider::OpenAI => write!(f, "openai"),
            LlmProvider::Anthropic => write!(f, "anthropic"),
            LlmProvider::Google => write!(f, "google"),
        }
    }
}

/// Detect LLM provider from the target hostname.
pub fn detect_provider(host: &str) -> Option<LlmProvider> {
    if host.contains("openai.com") || host.contains("chatgpt.com") {
        Some(LlmProvider::OpenAI)
    } else if host.contains("anthropic.com") {
        Some(LlmProvider::Anthropic)
    } else if host.contains("googleapis.com") || host.contains("generativelanguage") {
        Some(LlmProvider::Google)
    } else {
        None
    }
}

/// Check if a request body contains a `stream: true` field and optionally
/// override it to `false` for governance-critical deployments.
pub fn override_streaming_if_needed(
    body: &mut serde_json::Value,
    force_non_streaming: bool,
) -> bool {
    if !force_non_streaming {
        return false;
    }
    if let Some(stream) = body.get_mut("stream") {
        if stream.as_bool() == Some(true) {
            *stream = serde_json::Value::Bool(false);
            tracing::debug!("Overrode stream=true to stream=false (force_non_streaming policy)");
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------
    // Provider detection
    // ---------------------------------------------------------------

    #[test]
    fn detect_openai() {
        assert_eq!(detect_provider("api.openai.com"), Some(LlmProvider::OpenAI));
    }

    #[test]
    fn detect_anthropic() {
        assert_eq!(
            detect_provider("api.anthropic.com"),
            Some(LlmProvider::Anthropic)
        );
    }

    #[test]
    fn detect_google() {
        assert_eq!(
            detect_provider("generativelanguage.googleapis.com"),
            Some(LlmProvider::Google)
        );
    }

    #[test]
    fn detect_unknown() {
        assert_eq!(detect_provider("my-custom-llm.example.com"), None);
    }

    // ---------------------------------------------------------------
    // Streaming override
    // ---------------------------------------------------------------

    #[test]
    fn override_streaming() {
        let mut body = serde_json::json!({"model": "gpt-4", "stream": true});
        let overridden = override_streaming_if_needed(&mut body, true);
        assert!(overridden);
        assert_eq!(body["stream"], false);
    }

    #[test]
    fn no_override_when_disabled() {
        let mut body = serde_json::json!({"model": "gpt-4", "stream": true});
        let overridden = override_streaming_if_needed(&mut body, false);
        assert!(!overridden);
        assert_eq!(body["stream"], true);
    }

    #[test]
    fn no_override_when_already_false() {
        let mut body = serde_json::json!({"model": "gpt-4", "stream": false});
        let overridden = override_streaming_if_needed(&mut body, true);
        assert!(!overridden);
        assert_eq!(body["stream"], false);
    }

    #[test]
    fn no_override_when_field_absent() {
        let mut body = serde_json::json!({"model": "gpt-4"});
        let overridden = override_streaming_if_needed(&mut body, true);
        assert!(!overridden);
    }
}
