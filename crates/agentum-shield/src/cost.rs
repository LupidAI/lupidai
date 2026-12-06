//! Real-time LLM API cost tracking.
//!
//! Parses `usage` fields from LLM API responses to calculate per-session
//! and cumulative costs. Supports per-session budget enforcement.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// Per-1M token pricing for a model.
/// Prices in USD microcents (1 USD = 1_000_000 microcents) for integer arithmetic.
#[derive(Debug, Clone)]
pub struct ProviderPricing {
    pub name: String,
    /// Cost per 1M input tokens in microcents.
    pub input_per_1m: u64,
    /// Cost per 1M output tokens in microcents.
    pub output_per_1m: u64,
}

/// Default pricing table (as of 2026-04).
pub fn default_pricing() -> Vec<ProviderPricing> {
    vec![
        ProviderPricing {
            name: "gpt-4o".into(),
            input_per_1m: 2_500_000,
            output_per_1m: 10_000_000,
        },
        ProviderPricing {
            name: "gpt-4o-mini".into(),
            input_per_1m: 150_000,
            output_per_1m: 600_000,
        },
        ProviderPricing {
            name: "gpt-4-turbo".into(),
            input_per_1m: 10_000_000,
            output_per_1m: 30_000_000,
        },
        ProviderPricing {
            name: "claude-sonnet-4".into(),
            input_per_1m: 3_000_000,
            output_per_1m: 15_000_000,
        },
        ProviderPricing {
            name: "claude-opus-4".into(),
            input_per_1m: 15_000_000,
            output_per_1m: 75_000_000,
        },
        ProviderPricing {
            name: "claude-haiku-3.5".into(),
            input_per_1m: 800_000,
            output_per_1m: 4_000_000,
        },
        ProviderPricing {
            name: "claude-haiku-4-5".into(),
            input_per_1m: 800_000,
            output_per_1m: 4_000_000,
        },
        ProviderPricing {
            name: "claude-sonnet-4-5".into(),
            input_per_1m: 3_000_000,
            output_per_1m: 15_000_000,
        },
        ProviderPricing {
            name: "claude-sonnet-4-6".into(),
            input_per_1m: 3_000_000,
            output_per_1m: 15_000_000,
        },
        ProviderPricing {
            name: "gemini-1-5-pro".into(),
            input_per_1m: 1_250_000,
            output_per_1m: 5_000_000,
        },
        ProviderPricing {
            name: "gemini-1-5-flash".into(),
            input_per_1m: 75_000,
            output_per_1m: 300_000,
        },
    ]
}

/// Thread-safe cost accumulator.
#[derive(Debug)]
pub struct CostTracker {
    /// Accumulated cost in microcents (atomic for cross-task access).
    total_microcents: AtomicU64,
    /// Per-session budget in microcents. 0 = no limit.
    budget_microcents: u64,
    /// Total input tokens consumed.
    input_tokens: AtomicU64,
    /// Total output tokens consumed.
    output_tokens: AtomicU64,
}

/// Point-in-time snapshot of cost state.
#[derive(Debug, Clone, Serialize)]
pub struct CostSnapshot {
    pub total_usd: f64,
    pub budget_usd: Option<f64>,
    pub budget_remaining_usd: Option<f64>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub budget_exceeded: bool,
}

impl CostTracker {
    pub fn new(budget_usd: Option<f64>) -> Self {
        Self {
            total_microcents: AtomicU64::new(0),
            budget_microcents: budget_usd.map(|b| (b * 1_000_000.0) as u64).unwrap_or(0),
            input_tokens: AtomicU64::new(0),
            output_tokens: AtomicU64::new(0),
        }
    }

    /// Record token usage from an LLM response.
    /// Returns `true` if the budget has been exceeded after this usage.
    pub fn record_usage(&self, model: &str, input_tokens: u64, output_tokens: u64) -> bool {
        self.input_tokens.fetch_add(input_tokens, Ordering::Relaxed);
        self.output_tokens
            .fetch_add(output_tokens, Ordering::Relaxed);

        let pricing = find_pricing(model);
        let cost = (input_tokens * pricing.input_per_1m / 1_000_000)
            + (output_tokens * pricing.output_per_1m / 1_000_000);
        self.total_microcents.fetch_add(cost, Ordering::Relaxed);

        self.is_budget_exceeded()
    }

    /// Check whether the budget has been exceeded.
    pub fn is_budget_exceeded(&self) -> bool {
        if self.budget_microcents == 0 {
            return false;
        }
        self.total_microcents.load(Ordering::Relaxed) >= self.budget_microcents
    }

    /// Take a point-in-time snapshot of the cost state.
    pub fn snapshot(&self) -> CostSnapshot {
        let total = self.total_microcents.load(Ordering::Relaxed);
        let total_usd = total as f64 / 1_000_000.0;
        let budget_usd = if self.budget_microcents > 0 {
            Some(self.budget_microcents as f64 / 1_000_000.0)
        } else {
            None
        };
        let remaining = budget_usd.map(|b| (b - total_usd).max(0.0));

        CostSnapshot {
            total_usd,
            budget_usd,
            budget_remaining_usd: remaining,
            input_tokens: self.input_tokens.load(Ordering::Relaxed),
            output_tokens: self.output_tokens.load(Ordering::Relaxed),
            budget_exceeded: self.is_budget_exceeded(),
        }
    }

    /// Format cost for display, e.g. `"$1.47"` or `"$1.47 / $10.00"`.
    pub fn display(&self) -> String {
        let snap = self.snapshot();
        if let Some(budget) = snap.budget_usd {
            format!("${:.2} / ${:.2}", snap.total_usd, budget)
        } else {
            format!("${:.2}", snap.total_usd)
        }
    }
}

fn find_pricing(model: &str) -> ProviderPricing {
    let model_lower = model.to_lowercase();
    for p in default_pricing() {
        if model_lower.contains(&p.name.to_lowercase()) {
            return p;
        }
    }
    // Default fallback pricing (GPT-4o tier)
    ProviderPricing {
        name: "unknown".into(),
        input_per_1m: 2_500_000,
        output_per_1m: 10_000_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_tracking_accumulates() {
        let tracker = CostTracker::new(None);
        tracker.record_usage("gpt-4o", 1000, 500);
        tracker.record_usage("gpt-4o", 2000, 1000);

        let snap = tracker.snapshot();
        assert!(snap.total_usd > 0.0);
        assert_eq!(snap.input_tokens, 3000);
        assert_eq!(snap.output_tokens, 1500);
        assert!(!snap.budget_exceeded);
    }

    #[test]
    fn budget_enforcement() {
        let tracker = CostTracker::new(Some(0.01)); // $0.01 budget
                                                    // Record a large usage that should exceed budget
        let exceeded = tracker.record_usage("claude-opus-4", 1_000_000, 500_000);
        assert!(exceeded || tracker.is_budget_exceeded());
    }

    #[test]
    fn display_format() {
        let tracker = CostTracker::new(Some(10.0));
        tracker.record_usage("gpt-4o-mini", 100_000, 50_000);
        let display = tracker.display();
        assert!(display.contains('$'));
        assert!(display.contains('/'));
    }

    #[test]
    fn unknown_model_uses_fallback() {
        let tracker = CostTracker::new(None);
        tracker.record_usage("my-custom-model-v3", 1000, 500);
        assert!(tracker.snapshot().total_usd > 0.0);
    }
}
