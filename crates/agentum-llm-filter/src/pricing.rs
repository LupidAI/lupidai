//! eP1f — best-effort LLM token-cost estimation.
//!
//! **This is a BEST-EFFORT ESTIMATE, not a billing-grade figure** (OQ-4). The
//! price table below is a small, hardcoded snapshot of public list prices for
//! the first-class providers, expressed in **USD per 1,000,000 tokens**
//! (separate input/output rates). It does NOT account for: cached-input
//! discounts, batch-API discounts, tiered/volume pricing, region surcharges,
//! provider price changes after this snapshot, or fine-tuned-model premiums.
//! Treat `cost_usd` on the GovernedTurnRecord as a rough order-of-magnitude
//! signal for behavior analytics — never as an invoice line.
//!
//! Unknown `(provider, model)` pairs return `None`: we never guess a price.
//! The caller stamps `cost_usd = None` in that case (the column stays NULL),
//! which is the honest signal that we could not estimate this turn's cost.
//!
//! Snapshot date: 2026-06 (public list prices at time of writing).

/// One model's list price, in USD per 1,000,000 tokens.
struct ModelPrice {
    /// Provider key, lowercased (matches `LlmProvider`'s lowercased name).
    provider: &'static str,
    /// Model-name prefix to match (case-insensitive, prefix match). A prefix
    /// lets a dated model id (`gpt-4o-2024-08-06`, `claude-3-5-sonnet-latest`)
    /// resolve to the family rate without an entry per snapshot.
    model_prefix: &'static str,
    /// USD per 1M input (prompt) tokens.
    input_per_1m: f64,
    /// USD per 1M output (completion) tokens.
    output_per_1m: f64,
}

/// Hardcoded best-effort price table (USD per 1M tokens). Public list prices,
/// 2026-06 snapshot. Order matters only for prefix disambiguation: longer /
/// more specific prefixes are listed before their shorter families so the
/// first match wins (e.g. `gpt-4o-mini` before `gpt-4o`).
const PRICE_TABLE: &[ModelPrice] = &[
    // ── OpenAI ───────────────────────────────────────────────────────────
    ModelPrice {
        provider: "openai",
        model_prefix: "gpt-4o-mini",
        input_per_1m: 0.15,
        output_per_1m: 0.60,
    },
    ModelPrice {
        provider: "openai",
        model_prefix: "gpt-4o",
        input_per_1m: 2.50,
        output_per_1m: 10.00,
    },
    // ── Anthropic ────────────────────────────────────────────────────────
    // claude-3.7 / claude-3-7 sonnet
    ModelPrice {
        provider: "anthropic",
        model_prefix: "claude-3-7",
        input_per_1m: 3.00,
        output_per_1m: 15.00,
    },
    ModelPrice {
        provider: "anthropic",
        model_prefix: "claude-3.7",
        input_per_1m: 3.00,
        output_per_1m: 15.00,
    },
    // claude-3.5 / claude-3-5 sonnet
    ModelPrice {
        provider: "anthropic",
        model_prefix: "claude-3-5",
        input_per_1m: 3.00,
        output_per_1m: 15.00,
    },
    ModelPrice {
        provider: "anthropic",
        model_prefix: "claude-3.5",
        input_per_1m: 3.00,
        output_per_1m: 15.00,
    },
    // ── DeepSeek ─────────────────────────────────────────────────────────
    ModelPrice {
        provider: "deepseek",
        model_prefix: "deepseek-chat",
        input_per_1m: 0.27,
        output_per_1m: 1.10,
    },
    ModelPrice {
        provider: "deepseek",
        model_prefix: "deepseek-reasoner",
        input_per_1m: 0.55,
        output_per_1m: 2.19,
    },
    ModelPrice {
        provider: "deepseek",
        model_prefix: "deepseek-v4-pro",
        input_per_1m: 0.42,
        output_per_1m: 0.84,
    },
    ModelPrice {
        provider: "deepseek",
        model_prefix: "deepseek-v4-flash",
        input_per_1m: 0.14,
        output_per_1m: 0.28,
    },
];

/// Normalize a `provider` hint into a price-table provider key.
///
/// The R22 carrier convention keys `provider` to the upstream HOST (e.g.
/// `api.deepseek.com`), and the `LlmProvider` enum classifies DeepSeek as
/// OpenAI-compatible, so neither alone is a reliable price-table key. This
/// resolves the host (or a bare provider name) to one of the table's provider
/// keys by substring. Returns `None` for an unrecognized provider — the caller
/// leaves `cost_usd` NULL rather than guessing.
fn provider_key(provider: &str) -> Option<&'static str> {
    let p = provider.to_ascii_lowercase();
    if p.contains("deepseek") {
        Some("deepseek")
    } else if p.contains("anthropic") {
        Some("anthropic")
    } else if p.contains("openai") {
        Some("openai")
    } else {
        None
    }
}

/// Estimate the USD cost of a governed turn from its token counts.
///
/// **Best-effort estimate only** (OQ-4) — see the module-level doc. Returns
/// `None` when the `(provider, model)` pair is not in the snapshot table; the
/// caller leaves `cost_usd` NULL in that case rather than guessing. `provider`
/// is resolved via [`provider_key`] (it may be a host like `api.deepseek.com`
/// or a bare name like `openai`); `model` is matched case-insensitively by
/// prefix so dated/aliased model ids resolve to their family rate.
pub fn estimate_cost_usd(
    provider: &str,
    model: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
) -> Option<f64> {
    let provider_key = provider_key(provider)?;
    let model_lc = model.to_ascii_lowercase();
    let entry = PRICE_TABLE.iter().find(|p| {
        p.provider == provider_key && model_lc.starts_with(&p.model_prefix.to_ascii_lowercase())
    })?;
    let input_cost = (prompt_tokens as f64 / 1_000_000.0) * entry.input_per_1m;
    let output_cost = (completion_tokens as f64 / 1_000_000.0) * entry.output_per_1m;
    Some(input_cost + output_cost)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_openai_gpt4o_known() {
        // 1M prompt @ $2.50 + 1M completion @ $10.00 = $12.50.
        let cost = estimate_cost_usd("openai", "gpt-4o", 1_000_000, 1_000_000)
            .expect("gpt-4o is in the table");
        assert!((cost - 12.50).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_openai_gpt4o_mini_prefix_wins_over_gpt4o() {
        // gpt-4o-mini must NOT resolve to the gpt-4o family rate.
        // 1M @ $0.15 + 1M @ $0.60 = $0.75.
        let cost = estimate_cost_usd("openai", "gpt-4o-mini", 1_000_000, 1_000_000)
            .expect("gpt-4o-mini is in the table");
        assert!((cost - 0.75).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_dated_model_id_resolves_via_prefix() {
        // A dated model id resolves to the family rate via prefix match.
        let cost = estimate_cost_usd("openai", "gpt-4o-2024-08-06", 1_000_000, 0)
            .expect("dated gpt-4o resolves via prefix");
        assert!((cost - 2.50).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_anthropic_claude_35_known() {
        let cost = estimate_cost_usd(
            "anthropic",
            "claude-3-5-sonnet-20241022",
            1_000_000,
            1_000_000,
        )
        .expect("claude-3.5 is in the table");
        assert!((cost - 18.00).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_deepseek_chat_known() {
        let cost = estimate_cost_usd("deepseek", "deepseek-chat", 1_000_000, 1_000_000)
            .expect("deepseek-chat is in the table");
        assert!((cost - 1.37).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_deepseek_v4_pro_known() {
        // LOG-R2: the live LobeChat model deepseek-v4-pro must resolve so
        // cost_usd stops coming back NULL. 1000 prompt @ $0.42/M + 500
        // completion @ $0.84/M = 0.00042 + 0.00042 = 0.00084.
        let cost = estimate_cost_usd("deepseek", "deepseek-v4-pro", 1000, 500)
            .expect("deepseek-v4-pro is in the table");
        let expected = 1000.0 * (0.42 / 1_000_000.0) + 500.0 * (0.84 / 1_000_000.0);
        assert!(cost > 0.0, "cost must be positive, got {cost}");
        assert!((cost - expected).abs() < 1e-12, "got {cost}");
    }

    #[test]
    fn estimate_deepseek_v4_flash_known() {
        // LOG-R2: deepseek-v4-flash likewise. 1000 prompt @ $0.14/M + 500
        // completion @ $0.28/M = 0.00014 + 0.00014 = 0.00028.
        let cost = estimate_cost_usd("deepseek", "deepseek-v4-flash", 1000, 500)
            .expect("deepseek-v4-flash is in the table");
        let expected = 1000.0 * (0.14 / 1_000_000.0) + 500.0 * (0.28 / 1_000_000.0);
        assert!(cost > 0.0, "cost must be positive, got {cost}");
        assert!((cost - expected).abs() < 1e-12, "got {cost}");
    }

    #[test]
    fn estimate_case_insensitive() {
        let cost =
            estimate_cost_usd("OpenAI", "GPT-4o", 0, 1_000_000).expect("case-insensitive match");
        assert!((cost - 10.00).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_provider_from_host() {
        // The R22 carrier passes the upstream host as `provider`; it must
        // resolve to the price-table key by substring.
        let cost = estimate_cost_usd("api.deepseek.com", "deepseek-chat", 1_000_000, 1_000_000)
            .expect("deepseek host resolves");
        assert!((cost - 1.37).abs() < 1e-9, "got {cost}");

        let cost = estimate_cost_usd("api.openai.com", "gpt-4o", 1_000_000, 0)
            .expect("openai host resolves");
        assert!((cost - 2.50).abs() < 1e-9, "got {cost}");
    }

    #[test]
    fn estimate_unknown_provider_is_none() {
        assert!(estimate_cost_usd("mistral", "mistral-large", 100, 100).is_none());
    }

    #[test]
    fn estimate_unknown_model_is_none() {
        // Known provider, unknown model family → None (never guess).
        assert!(estimate_cost_usd("openai", "o1-preview", 100, 100).is_none());
    }

    #[test]
    fn estimate_zero_tokens_is_zero_for_known_model() {
        let cost = estimate_cost_usd("openai", "gpt-4o", 0, 0).expect("known model");
        assert_eq!(cost, 0.0);
    }
}
