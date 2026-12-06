/// LLM pricing book for cost attribution.
///
/// Maps model IDs to input/output rates per million tokens. Used by the
/// gateway to enrich `LlmCall` events with `cost_usd` at emission time.
use agentum_core::config::PricingModelConfig;
use std::collections::HashMap;

/// Per-model pricing entry (rates in USD per million tokens).
#[derive(Debug, Clone)]
pub struct ModelPricing {
    pub id: String,
    pub input_per_million: f64,
    pub output_per_million: f64,
}

impl From<PricingModelConfig> for ModelPricing {
    fn from(c: PricingModelConfig) -> Self {
        Self {
            id: c.id,
            input_per_million: c.input_per_million,
            output_per_million: c.output_per_million,
        }
    }
}

/// Hot-reloadable collection of all configured model pricing entries.
#[derive(Debug, Default, Clone)]
pub struct PricingBook {
    models: HashMap<String, ModelPricing>,
}

impl PricingBook {
    /// Build a `PricingBook` from the app config slice.
    pub fn from_models(configs: Vec<PricingModelConfig>) -> Self {
        let models = configs
            .into_iter()
            .map(|c| {
                let id = c.id.clone();
                (id, ModelPricing::from(c))
            })
            .collect();
        Self { models }
    }

    /// Look up cost for a given model and token counts.
    ///
    /// Returns `None` if the model is not in the book.
    pub fn compute_cost(
        &self,
        model_id: &str,
        input_tokens: u64,
        output_tokens: u64,
    ) -> Option<f64> {
        let p = self.models.get(model_id)?;
        let cost = (input_tokens as f64 * p.input_per_million
            + output_tokens as f64 * p.output_per_million)
            / 1_000_000.0;
        Some(cost)
    }

    /// Returns true if the book has no entries.
    pub fn is_empty(&self) -> bool {
        self.models.is_empty()
    }

    /// Returns the number of model pricing entries in the book.
    pub fn len(&self) -> usize {
        self.models.len()
    }
}
