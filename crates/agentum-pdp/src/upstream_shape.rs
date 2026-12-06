//! SHAPE-1 — R22-LOCAL declarations describing an **internal** LLM gateway's
//! wire shape.
//!
//! # Why this module exists
//!
//! [`agentum_llm_filter::detect_provider`] answers *"is this an LLM call, and in
//! which wire shape?"* purely by **inference from PUBLIC provider conventions** —
//! Tier-1 leading path segments (`/v1/chat/completions`, `/v1/responses`, …) and
//! Tier-2 public hostnames (`api.openai.com`, `*.openai.azure.com`, …).
//!
//! R22 is the one consumer of that classifier pointed at an **operator-chosen
//! internal upstream**, and that breaks both tiers at once:
//!
//! * every Tier-2 host arm is dead by construction, because `upstream_host` is
//!   derived from the resolved upstream base — i.e. the internal gateway's own
//!   host, never a provider's;
//! * the path is the internal gateway's own convention, so only the handful of
//!   bare Tier-1 path arms can ever match.
//!
//! A real example this was built for: a gateway that serves `/gateway/responses`.
//! After the prefix strip that reduces to bare `/responses`, for which the shared
//! classifier has **no** arm (it has `/v1/responses` and `/api/v1/responses`, and
//! its generic `/responses` match is host-gated on `.openai.azure.com`). The
//! request is therefore unclassified, which under Enforce is a fail-closed 403
//! and under Observe is a filter-bypassing passthrough. Meanwhile bare
//! `/chat/completions` *does* have an arm — so the failure is silent and
//! surface-specific, which is exactly what makes it hard to notice.
//!
//! # Why NOT widen the shared classifier
//!
//! `detect_provider` also drives the cloud gateway and the endpoint shield-proxy.
//! shield-proxy intercepts essentially every host by default and never calls
//! [`agentum_llm_filter::confirm_llm_request`], so it has no second gate. Adding
//! a bare `/responses` arm there would pull arbitrary hosts' traffic into prompt
//! DLP, hard-deny non-LLM API calls under Enforce, and — worst — silently starve
//! the MCP `tools/call` fences on that plane, which are keyed on
//! `provider.is_none()`. That regression's symptom is **missing enforcement, not
//! an error**. So the shared classifier stays byte-identical and R22 declares
//! locally instead: inference for public upstreams, declaration for internal ones.
//!
//! # Safety properties
//!
//! 1. **Declarations can only turn `None` into `Some`.** The caller composes them
//!    as `detect_provider(..).or(declared_hint)`, so the shared verdict always
//!    wins and an operator typo can never re-shape a canonical path.
//! 2. **Empty configuration is a total no-op.** With both knobs unset every code
//!    path is byte-for-byte the pre-existing behaviour.
//! 3. **Malformed entries are skipped with a warning**, never mapped to a default
//!    provider, so a typo degrades toward the existing fail-closed behaviour
//!    rather than toward mis-classification.

use agentum_llm_filter::LlmProvider;
use serde_json::Value;

/// One `[<segment>:]<value>` entry. `scope: None` applies to every proxy
/// provider segment (the pre-existing unscoped behaviour).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scoped {
    scope: Option<String>,
    value: String,
    /// Declared wire shape. `None` for strip-prefix entries.
    shape: Option<LlmProvider>,
}

/// Operator-declared normalisation rules for internal upstreams.
///
/// Built once at startup from config and shared on `ProxyState`; the accessors
/// are pure and allocation-light so they are safe on the request hot path.
#[derive(Debug, Clone, Default)]
pub struct ShapeRules {
    strip_prefixes: Vec<Scoped>,
    declared_shapes: Vec<Scoped>,
}

/// Parse a shape token into a provider. Unknown tokens return `None` so the
/// caller can skip-and-warn rather than guess.
fn parse_shape(token: &str) -> Option<LlmProvider> {
    match token.trim().to_ascii_lowercase().as_str() {
        "openai" => Some(LlmProvider::OpenAi),
        "anthropic" => Some(LlmProvider::Anthropic),
        "cohere" | "cohere_native" => Some(LlmProvider::CohereNative),
        "gemini" | "gemini_native" => Some(LlmProvider::GeminiNative),
        "bedrock_converse" => Some(LlmProvider::BedrockConverse),
        "bedrock_invoke" => Some(LlmProvider::BedrockInvokePassthrough),
        _ => None,
    }
}

/// Split an optional `<segment>:` scope off the front of an entry.
///
/// A `:` counts as a scope separator only when it appears BEFORE any `/`, so a
/// plain path entry such as `/gateway` parses unscoped exactly as before.
fn split_scope(entry: &str) -> (Option<String>, &str) {
    match (entry.find(':'), entry.find('/')) {
        (Some(c), Some(s)) if c < s => (Some(entry[..c].trim().to_string()), &entry[c + 1..]),
        (Some(c), None) => (Some(entry[..c].trim().to_string()), &entry[c + 1..]),
        _ => (None, entry),
    }
}

/// Does `path` match `candidate` on a path boundary?
///
/// `/responses` matches `/responses` and `/responses/x`, never `/responsesx`.
/// Shared by the strip and declare paths so both use identical boundary rules.
fn boundary_match<'a>(path: &'a str, candidate: &str) -> Option<&'a str> {
    path.strip_prefix(candidate)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl ShapeRules {
    /// Build from the two raw config strings.
    ///
    /// * `strip` — comma-separated `[<segment>:]<prefix>` (e.g. `/gateway`,
    ///   `acme:/gateway`). Backwards-compatible with the original unscoped
    ///   `PDP_PROXY_STRIP_PATH_PREFIX` value.
    /// * `shapes` — comma-separated `[<segment>:]<path>=<shape>` (e.g.
    ///   `/responses=openai`, `acme:/responses=openai`).
    ///
    /// Entries that are empty, malformed, or name an unknown shape are skipped
    /// with a `tracing::warn!` so a typo is visible instead of silently reducing
    /// coverage.
    pub fn from_config_strings(strip: &str, shapes: &str) -> Self {
        let mut strip_prefixes = Vec::new();
        for raw in strip.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            let (scope, value) = split_scope(entry);
            let value = value.trim().trim_end_matches('/');
            if value.is_empty() {
                tracing::warn!(
                    entry = raw,
                    "PDP_PROXY_STRIP_PATH_PREFIX: empty prefix — skipped"
                );
                continue;
            }
            strip_prefixes.push(Scoped {
                scope,
                value: value.to_string(),
                shape: None,
            });
        }

        let mut declared_shapes = Vec::new();
        for raw in shapes.split(',') {
            let entry = raw.trim();
            if entry.is_empty() {
                continue;
            }
            let (scope, rest) = split_scope(entry);
            let Some((path, token)) = rest.split_once('=') else {
                tracing::warn!(
                    entry = raw,
                    "PDP_PROXY_PATH_SHAPE: expected `[<segment>:]<path>=<shape>` — skipped"
                );
                continue;
            };
            let path = path.trim().trim_end_matches('/');
            let Some(shape) = parse_shape(token) else {
                tracing::warn!(
                    entry = raw,
                    "PDP_PROXY_PATH_SHAPE: unknown shape (expected one of openai, anthropic, \
                     cohere, gemini, bedrock_converse, bedrock_invoke) — skipped"
                );
                continue;
            };
            if path.is_empty() {
                tracing::warn!(entry = raw, "PDP_PROXY_PATH_SHAPE: empty path — skipped");
                continue;
            }
            declared_shapes.push(Scoped {
                scope,
                value: path.to_string(),
                shape: Some(shape),
            });
        }

        Self {
            strip_prefixes,
            declared_shapes,
        }
    }

    /// `true` when nothing is declared — used to keep the boot log quiet and to
    /// assert inertness in tests.
    pub fn is_empty(&self) -> bool {
        self.strip_prefixes.is_empty() && self.declared_shapes.is_empty()
    }

    /// Human-readable summary for the startup log, so a live deployment proves
    /// its own configuration instead of requiring a code audit.
    pub fn describe(&self) -> String {
        let strip: Vec<String> = self
            .strip_prefixes
            .iter()
            .map(|s| match &s.scope {
                Some(sc) => format!("{sc}:{}", s.value),
                None => s.value.clone(),
            })
            .collect();
        let shapes: Vec<String> = self
            .declared_shapes
            .iter()
            .map(|s| {
                let shape = s.shape.map(|p| format!("{p:?}")).unwrap_or_default();
                match &s.scope {
                    Some(sc) => format!("{sc}:{}={shape}", s.value),
                    None => format!("{}={shape}", s.value),
                }
            })
            .collect();
        format!(
            "strip=[{}] shapes=[{}]",
            strip.join(", "),
            shapes.join(", ")
        )
    }

    fn applies(entry: &Scoped, segment: &str) -> bool {
        match &entry.scope {
            None => true,
            Some(sc) => sc.eq_ignore_ascii_case(segment),
        }
    }

    /// The path handed to `detect_provider`: query stripped, then the first
    /// matching declared prefix removed. The FORWARDED path is never affected.
    ///
    /// Semantics are identical to the original inline F1 implementation: split at
    /// `?`, first match wins, boundary-safe, and a whole-path match maps to `/`.
    pub fn detection_path(&self, segment: &str, path_with_query: &str) -> String {
        let no_query = path_with_query.split('?').next().unwrap_or(path_with_query);
        for entry in self
            .strip_prefixes
            .iter()
            .filter(|e| Self::applies(e, segment))
        {
            if let Some(rest) = boundary_match(no_query, &entry.value) {
                return if rest.is_empty() {
                    "/".to_string()
                } else {
                    rest.to_string()
                };
            }
        }
        no_query.to_string()
    }

    /// The operator-declared shape for an already-normalised detection path, if
    /// any. Boundary-matched, so `/responses` covers `/responses/x` but never
    /// `/responsesx`.
    pub fn declared_shape(&self, segment: &str, detection_path: &str) -> Option<LlmProvider> {
        self.declared_shapes
            .iter()
            .filter(|e| Self::applies(e, segment))
            .find(|e| boundary_match(detection_path, &e.value).is_some())
            .and_then(|e| e.shape)
    }
}

/// Confirm a body against a **declared** shape, dropping ONLY the top-level
/// `model` precondition.
///
/// This is a deliberate, documented MIRROR of
/// [`agentum_llm_filter::confirm_llm_request`] (see its `match` on `hint`): every
/// structural content marker is kept exactly — `messages` array for
/// Anthropic/Cohere, `messages` **or** any `input` for OpenAI, `contents` array
/// for Gemini, `messages` for Bedrock Converse, non-empty object for Bedrock
/// Invoke — so an arbitrary JSON object can still never confirm.
///
/// Only the `model` requirement is relaxed, and only when the caller has an
/// operator declaration for this exact `(segment, path)`. Internal gateways
/// legitimately omit `model` because they resolve the model and account
/// server-side from their own config, which the shared classifier treats as a
/// protocol invariant.
///
/// ⚠️ CONSEQUENCE, surfaced rather than hidden: a model-less confirmed turn
/// carries an empty `model` into the Cedar context, so **model-keyed Cedar rules
/// will not match those turns**. The caller stamps `model_absent` on the audit
/// row for exactly this reason.
///
/// Bedrock/Gemini hints are delegated to the shared function, which already
/// exempts them from the `model` precondition — so there is one implementation of
/// those arms, not two.
pub fn confirm_declared_shape(hint: LlmProvider, body: &Value) -> Option<LlmProvider> {
    match hint {
        LlmProvider::BedrockConverse
        | LlmProvider::BedrockInvokePassthrough
        | LlmProvider::GeminiNative => agentum_llm_filter::confirm_llm_request(hint, body),
        LlmProvider::Anthropic => body
            .get("messages")
            .and_then(|m| m.as_array())
            .map(|_| LlmProvider::Anthropic),
        LlmProvider::CohereNative => body
            .get("messages")
            .and_then(|m| m.as_array())
            .map(|_| LlmProvider::CohereNative),
        LlmProvider::OpenAi => {
            if body.get("messages").and_then(|m| m.as_array()).is_some() {
                return Some(LlmProvider::OpenAi);
            }
            // Responses API: `input` may be a string or an array.
            if body.get("input").is_some() {
                return Some(LlmProvider::OpenAi);
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The default is INERT: no strip, no declaration, so the detection path is
    /// just the query-stripped input and nothing is ever declared. This is the
    /// property that makes the change safe for every existing deployment.
    #[test]
    fn default_rules_are_a_total_no_op() {
        let r = ShapeRules::default();
        assert!(r.is_empty());
        assert_eq!(
            r.detection_path("acme", "/gateway/responses"),
            "/gateway/responses"
        );
        assert_eq!(
            r.detection_path("acme", "/v1/chat/completions?stream=true"),
            "/v1/chat/completions",
            "query is still stripped — that half is unconditional"
        );
        assert_eq!(r.declared_shape("acme", "/responses"), None);
    }

    /// Backwards compatibility with the original unscoped
    /// `PDP_PROXY_STRIP_PATH_PREFIX`, including boundary safety and the
    /// whole-path-maps-to-"/" rule.
    #[test]
    fn unscoped_strip_matches_the_original_f1_semantics() {
        let r = ShapeRules::from_config_strings("/gateway", "");
        assert_eq!(
            r.detection_path("acme", "/gateway/responses"),
            "/responses"
        );
        assert_eq!(
            r.detection_path("acme", "/gateway/chat/completions?x=1"),
            "/chat/completions"
        );
        assert_eq!(r.detection_path("acme", "/gateway"), "/");
        // Boundary safety: `/gatewayx` must NOT be treated as the `/gateway` prefix.
        assert_eq!(
            r.detection_path("acme", "/gatewayx/responses"),
            "/gatewayx/responses"
        );
        // Trailing slashes in config are tolerated.
        assert_eq!(
            ShapeRules::from_config_strings("/gateway/ , ", "").detection_path("n", "/gateway/a"),
            "/a"
        );
    }

    /// Scoping: an entry may be limited to one proxy provider segment.
    #[test]
    fn scoped_entries_apply_only_to_their_segment() {
        let r = ShapeRules::from_config_strings("acme:/gateway", "acme:/responses=openai");
        assert_eq!(
            r.detection_path("acme", "/gateway/responses"),
            "/responses"
        );
        assert_eq!(
            r.detection_path("other", "/gateway/responses"),
            "/gateway/responses",
            "a scoped prefix must not affect a different segment"
        );
        assert_eq!(
            r.declared_shape("acme", "/responses"),
            Some(LlmProvider::OpenAi)
        );
        assert_eq!(r.declared_shape("other", "/responses"), None);
        // Segment comparison is case-insensitive (the URL segment casing is not ours).
        assert_eq!(
            r.declared_shape("ACME", "/responses"),
            Some(LlmProvider::OpenAi)
        );
    }

    /// The declaration is boundary-matched, and every shape token maps.
    #[test]
    fn declared_shape_is_boundary_matched_and_covers_every_token() {
        let r = ShapeRules::from_config_strings("", "/responses=openai");
        assert_eq!(
            r.declared_shape("n", "/responses"),
            Some(LlmProvider::OpenAi)
        );
        assert_eq!(
            r.declared_shape("n", "/responses/abc"),
            Some(LlmProvider::OpenAi),
            "sub-paths of a declared collection are covered"
        );
        assert_eq!(
            r.declared_shape("n", "/responsesx"),
            None,
            "a non-boundary prefix must NOT match"
        );

        for (token, want) in [
            ("openai", LlmProvider::OpenAi),
            ("anthropic", LlmProvider::Anthropic),
            ("cohere", LlmProvider::CohereNative),
            ("gemini", LlmProvider::GeminiNative),
            ("bedrock_converse", LlmProvider::BedrockConverse),
            ("bedrock_invoke", LlmProvider::BedrockInvokePassthrough),
        ] {
            let r = ShapeRules::from_config_strings("", &format!("/p={token}"));
            assert_eq!(r.declared_shape("n", "/p"), Some(want), "token {token}");
        }
    }

    /// Malformed input must be SKIPPED, never mapped to a default provider —
    /// a typo has to degrade toward the existing fail-closed behaviour.
    #[test]
    fn malformed_entries_are_skipped_not_defaulted() {
        // Missing `=<shape>`, unknown shape, empty path, empty prefix.
        let r = ShapeRules::from_config_strings(" , ", "/responses, /p=banana, =openai, ");
        assert!(
            r.is_empty(),
            "every malformed entry must be dropped, leaving an inert rule set"
        );
        assert_eq!(r.declared_shape("n", "/responses"), None);
        assert_eq!(r.declared_shape("n", "/p"), None);
    }

    /// The relaxation drops ONLY the model precondition: structural markers are
    /// still mandatory, so an arbitrary object can never confirm.
    #[test]
    fn confirm_declared_shape_drops_model_but_keeps_structure() {
        // OpenAI chat shape without a model — the case an internal gateway sends.
        let chat = json!({ "messages": [{ "role": "user", "content": "hi" }] });
        assert_eq!(
            agentum_llm_filter::confirm_llm_request(LlmProvider::OpenAi, &chat),
            None,
            "baseline: the SHARED confirm still rejects a model-less body"
        );
        assert_eq!(
            confirm_declared_shape(LlmProvider::OpenAi, &chat),
            Some(LlmProvider::OpenAi)
        );

        // Responses shape without a model, `input` as array and as string.
        assert_eq!(
            confirm_declared_shape(
                LlmProvider::OpenAi,
                &json!({ "input": [{ "role": "user" }] })
            ),
            Some(LlmProvider::OpenAi)
        );
        assert_eq!(
            confirm_declared_shape(LlmProvider::OpenAi, &json!({ "input": "hello" })),
            Some(LlmProvider::OpenAi)
        );

        // Structure still required.
        assert_eq!(
            confirm_declared_shape(LlmProvider::OpenAi, &json!({ "foo": "bar" })),
            None,
            "an arbitrary object must NEVER confirm"
        );
        assert_eq!(
            confirm_declared_shape(LlmProvider::Anthropic, &json!({ "input": "x" })),
            None,
            "Anthropic requires a messages ARRAY, not OpenAI's input"
        );
        assert_eq!(
            confirm_declared_shape(LlmProvider::CohereNative, &json!({ "messages": [] })),
            Some(LlmProvider::CohereNative)
        );
    }

    /// Mirror-drift guard: with a model PRESENT the mirror must agree with the
    /// shared function for every hint. If the shared confirm gains a new
    /// structural marker, this fails and points at the mirror.
    #[test]
    fn mirror_agrees_with_shared_confirm_when_model_is_present() {
        let bodies = [
            json!({ "model": "m", "messages": [{ "role": "user", "content": "x" }] }),
            json!({ "model": "m", "input": "x" }),
            json!({ "model": "m", "contents": [{ "parts": [] }] }),
            json!({ "model": "m", "foo": "bar" }),
        ];
        for hint in [
            LlmProvider::OpenAi,
            LlmProvider::Anthropic,
            LlmProvider::CohereNative,
            LlmProvider::GeminiNative,
            LlmProvider::BedrockConverse,
            LlmProvider::BedrockInvokePassthrough,
        ] {
            for body in &bodies {
                assert_eq!(
                    confirm_declared_shape(hint, body),
                    agentum_llm_filter::confirm_llm_request(hint, body),
                    "mirror diverged for {hint:?} on {body}"
                );
            }
        }
    }
}
