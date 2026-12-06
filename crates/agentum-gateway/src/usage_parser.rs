//! LLM API response usage parser.
//!
//! Extracts token usage from LLM API responses for cost tracking and audit.
//! Supports OpenAI, Anthropic, and Google response formats.

use serde::Serialize;

/// Parsed usage from an LLM API response.
#[derive(Debug, Clone, Serialize)]
pub struct LlmUsage {
    /// Model name from the response (e.g., "gpt-4o", "claude-sonnet-4-20250514").
    pub model: String,
    /// Number of input/prompt tokens consumed.
    pub input_tokens: u64,
    /// Number of output/completion tokens generated.
    pub output_tokens: u64,
    /// Total tokens (input + output). Some providers report this directly.
    pub total_tokens: u64,
}

/// Try to extract usage data from an LLM API response body.
///
/// Returns `None` if the body doesn't contain recognizable usage data
/// (not an LLM response, or the provider doesn't include usage in this
/// response type). This is a best-effort parser — failure is silent.
pub fn extract_usage(body: &str) -> Option<LlmUsage> {
    let json: serde_json::Value = serde_json::from_str(body).ok()?;

    // OpenAI format: { "model": "gpt-4o", "usage": { "prompt_tokens": N, "completion_tokens": N, "total_tokens": N } }
    if let Some(usage) = json.get("usage") {
        let model = json
            .get("model")
            .and_then(|m| m.as_str())
            .unwrap_or("unknown")
            .to_string();

        // OpenAI style: prompt_tokens + completion_tokens
        let input = usage
            .get("prompt_tokens")
            .and_then(|v| v.as_u64())
            // Anthropic style: input_tokens
            .or_else(|| usage.get("input_tokens").and_then(|v| v.as_u64()))
            .unwrap_or(0);

        let output = usage
            .get("completion_tokens")
            .and_then(|v| v.as_u64())
            .or_else(|| usage.get("output_tokens").and_then(|v| v.as_u64()))
            .unwrap_or(0);

        let total = usage
            .get("total_tokens")
            .and_then(|v| v.as_u64())
            .unwrap_or(input + output);

        if input > 0 || output > 0 {
            return Some(LlmUsage {
                model,
                input_tokens: input,
                output_tokens: output,
                total_tokens: total,
            });
        }
    }

    // Google Gemini format: { "usageMetadata": { "promptTokenCount": N, "candidatesTokenCount": N, "totalTokenCount": N } }
    if let Some(usage) = json.get("usageMetadata") {
        let model = json
            .get("modelVersion")
            .and_then(|m| m.as_str())
            .unwrap_or("gemini")
            .to_string();

        let input = usage
            .get("promptTokenCount")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let output = usage
            .get("candidatesTokenCount")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let total = usage
            .get("totalTokenCount")
            .and_then(|v| v.as_u64())
            .unwrap_or(input + output);

        if input > 0 || output > 0 {
            return Some(LlmUsage {
                model,
                input_tokens: input,
                output_tokens: output,
                total_tokens: total,
            });
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_openai_usage() {
        let body = r#"{
            "id": "chatcmpl-abc",
            "model": "gpt-4o-2024-08-06",
            "usage": {
                "prompt_tokens": 150,
                "completion_tokens": 42,
                "total_tokens": 192
            }
        }"#;
        let usage = extract_usage(body).unwrap();
        assert_eq!(usage.model, "gpt-4o-2024-08-06");
        assert_eq!(usage.input_tokens, 150);
        assert_eq!(usage.output_tokens, 42);
        assert_eq!(usage.total_tokens, 192);
    }

    #[test]
    fn parse_anthropic_usage() {
        let body = r#"{
            "id": "msg_01",
            "model": "claude-sonnet-4-20250514",
            "usage": {
                "input_tokens": 200,
                "output_tokens": 85
            }
        }"#;
        let usage = extract_usage(body).unwrap();
        assert_eq!(usage.model, "claude-sonnet-4-20250514");
        assert_eq!(usage.input_tokens, 200);
        assert_eq!(usage.output_tokens, 85);
        assert_eq!(usage.total_tokens, 285);
    }

    #[test]
    fn parse_google_gemini_usage() {
        let body = r#"{
            "modelVersion": "gemini-1.5-flash",
            "usageMetadata": {
                "promptTokenCount": 100,
                "candidatesTokenCount": 50,
                "totalTokenCount": 150
            }
        }"#;
        let usage = extract_usage(body).unwrap();
        assert_eq!(usage.model, "gemini-1.5-flash");
        assert_eq!(usage.input_tokens, 100);
        assert_eq!(usage.output_tokens, 50);
        assert_eq!(usage.total_tokens, 150);
    }

    #[test]
    fn returns_none_for_non_llm_response() {
        let body = r#"{"status": "ok", "data": [1,2,3]}"#;
        assert!(extract_usage(body).is_none());
    }

    #[test]
    fn returns_none_for_invalid_json() {
        assert!(extract_usage("not json at all").is_none());
        assert!(extract_usage("").is_none());
    }

    #[test]
    fn returns_none_for_zero_tokens() {
        let body = r#"{"model": "gpt-4o", "usage": {"prompt_tokens": 0, "completion_tokens": 0}}"#;
        assert!(extract_usage(body).is_none());
    }

    #[test]
    fn handles_missing_model_field() {
        let body =
            r#"{"usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}}"#;
        let usage = extract_usage(body).unwrap();
        assert_eq!(usage.model, "unknown");
        assert_eq!(usage.total_tokens, 15);
    }
}
