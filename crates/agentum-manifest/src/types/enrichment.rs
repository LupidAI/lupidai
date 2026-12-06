//! `spec.enrichment` — webhook fan-out for context enrichment.
//!
//! Rule 21 (`EnrichmentWebhookNotHttps`) enforces HTTPS-only URLs (with an
//! `allow_http: true` escape hatch for dev only — Spec 1's identity-schema
//! rules.md §9).

use serde::{Deserialize, Serialize};

/// `spec.enrichment` block.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EnrichmentBlock {
    /// Outbound webhooks.
    #[serde(default)]
    pub webhooks: Vec<EnrichmentWebhook>,
}

/// One entry of `spec.enrichment.webhooks[]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrichmentWebhook {
    /// Stable webhook id.
    pub id: String,
    /// Destination URL. Rule 21 requires `https://` unless `allow_http` is
    /// true.
    pub url: String,
    /// Dev-only escape hatch for `http://`. Rule 21 still emits a warning
    /// when set.
    #[serde(default)]
    pub allow_http: bool,
}
