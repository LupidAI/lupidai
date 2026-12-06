//! Task H2 — read-only shell command catalog listing for the policy UI.
//!
//! `GET /shell-catalog?tool=<shell tool>` (any authenticated operator,
//! Viewer+). Lists every entry of the versioned in-code catalog
//! (`agentum_llm_filter::shell_catalog`) for one configured shell tool with
//! the CALLER's tenant's EFFECTIVE tier (override-aware, via the same
//! [`TierResolver`] the gate and the observed-commands panel use), plus the
//! tenant's overrides of uncatalogued commands of that tool.
//!
//! Tenant isolation: overrides are read for `op.tenant_id` only; the
//! response exposes an override's effective tier + `tier_source` and nothing
//! else (no reason / author — those stay on the Owner-only overrides API).
//!
//! Caching: the response carries a strong `ETag` (SHA-256 of the body, so it
//! changes with `CATALOG_VERSION`, the shell tool list and ANY override
//! insert / update / delete) and `Cache-Control: private, no-cache`;
//! `If-None-Match` ⇒ 304.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agentum_core::AgentumError;
use agentum_llm_filter::{
    catalog_entries, entry_for_shell_action, flag_rules_for, ShellToolConfig, Tier, CATALOG_VERSION,
};

use crate::error::ApiError;
use crate::middleware::{require_role, OperatorIdentity, OperatorRole};
use crate::routes::endpoint_observed_commands::central_shell_tool_config;
use crate::shell_tiers::{is_concrete_shell_sub_action, TierResolver};
use crate::state::AppState;

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/shell-catalog", get(list_catalog))
}

#[derive(Debug, Default, Deserialize)]
pub struct CatalogQuery {
    /// Shell tool (`AGENTUM_SHELL_TOOLS`); default: the first configured.
    #[serde(default)]
    pub tool: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RequiredFlag {
    /// Any one of these must be present (e.g. `--no-pager`).
    pub any_of: Vec<String>,
    pub why: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CatalogEntryView {
    pub action: String,
    pub bin: String,
    pub verb: Option<String>,
    /// Effective tier for the caller's tenant (`low|medium|high|unknown`).
    pub tier: &'static str,
    pub catalog_tier: &'static str,
    /// `catalog` | `override`.
    pub tier_source: &'static str,
    pub hard_floor: bool,
    /// `false` for a tenant override of an uncatalogued command (no parser
    /// flag protection beyond the generic shell rules).
    pub catalogued: bool,
    pub rationale: Option<&'static str>,
    /// Shortest command the parser accepts (`journalctl --no-pager`).
    pub example_command: Option<String>,
    pub denied_flags: Vec<String>,
    pub required_flags: Vec<RequiredFlag>,
    /// The parser refuses this command with ANY argument (`env`).
    pub refuses_arguments: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CatalogBin {
    pub bin: String,
    /// The bin's own (verb-less) entry, if catalogued.
    pub bin_action: Option<String>,
    /// Catalogued verbs of the bin, in catalog order.
    pub verbs: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CatalogSummary {
    pub entries: usize,
    pub by_tier: BTreeMap<&'static str, usize>,
    pub hard_floor: usize,
    pub overridden: usize,
    pub denied_flag_entries: usize,
    pub required_flag_entries: usize,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CatalogResponse {
    pub catalog_version: &'static str,
    pub tool: String,
    /// All configured shell tools (selector options).
    pub tools: Vec<String>,
    pub summary: CatalogSummary,
    pub entries: Vec<CatalogEntryView>,
    pub bins: Vec<CatalogBin>,
}

fn entry_view(
    tiers: &TierResolver<'_>,
    action: String,
    bin: &str,
    verb: Option<&str>,
    catalogued: Option<&'static agentum_llm_filter::CatalogEntry>,
) -> CatalogEntryView {
    let (tier, tier_source) = tiers.effective_tier(&action);
    let required_flags = if catalogued.is_some() {
        flag_rules_for(bin, verb)
            .filter(|r| !r.require_any.is_empty())
            .map(|r| RequiredFlag {
                any_of: r.require_any.iter().map(|s| s.to_string()).collect(),
                why: r.require_why.to_string(),
            })
            .collect()
    } else {
        Vec::new()
    };
    CatalogEntryView {
        tier: tier.as_str(),
        catalog_tier: tiers.catalog_tier(&action).as_str(),
        tier_source,
        hard_floor: tiers.hard_floor(&action),
        catalogued: catalogued.is_some(),
        rationale: catalogued.map(|e| e.rationale),
        example_command: catalogued.map(|e| e.example_command()),
        denied_flags: catalogued.map(|e| e.denied_flags()).unwrap_or_default(),
        required_flags,
        refuses_arguments: catalogued.is_some_and(|e| e.refuses_arguments()),
        bin: bin.to_string(),
        verb: verb.map(str::to_string),
        action,
    }
}

/// Pure catalog view for `tool` with the tenant's `overrides` (action →
/// tier) applied. Overrides of other tools, non-concrete ids and hard
/// floors are ignored exactly as [`TierResolver`] ignores them.
pub(crate) fn build_catalog(
    cfg: &ShellToolConfig,
    tool: &str,
    overrides: HashMap<String, Tier>,
) -> CatalogResponse {
    let prefix = format!("tool:{tool}:");
    let uncatalogued: Vec<String> = overrides
        .keys()
        .filter(|a| {
            a.starts_with(&prefix)
                && is_concrete_shell_sub_action(cfg, a)
                && entry_for_shell_action(cfg, a).is_none()
        })
        .cloned()
        .collect();
    let tiers = TierResolver::with_overrides(cfg, overrides);

    let mut entries: Vec<CatalogEntryView> = catalog_entries()
        .map(|e| {
            entry_view(
                &tiers,
                format!("{prefix}{}", e.action_suffix()),
                e.bin,
                e.verb,
                Some(e),
            )
        })
        .collect();
    let mut extra: Vec<CatalogEntryView> = uncatalogued
        .into_iter()
        .filter_map(|action| {
            let sub = action.strip_prefix(&prefix)?.to_string();
            let (bin, verb) = match sub.split_once(':') {
                Some((b, v)) => (b.to_string(), Some(v.to_string())),
                None => (sub.clone(), None),
            };
            Some(entry_view(&tiers, action, &bin, verb.as_deref(), None))
        })
        .collect();
    extra.sort_by(|a, b| a.action.cmp(&b.action));
    entries.extend(extra);

    let mut bins: Vec<CatalogBin> = Vec::new();
    for e in &entries {
        let idx = match bins.iter().position(|b| b.bin == e.bin) {
            Some(i) => i,
            None => {
                bins.push(CatalogBin {
                    bin: e.bin.clone(),
                    bin_action: None,
                    verbs: Vec::new(),
                });
                bins.len() - 1
            }
        };
        match &e.verb {
            Some(v) => bins[idx].verbs.push(v.clone()),
            None => bins[idx].bin_action = Some(e.action.clone()),
        }
    }

    let mut by_tier: BTreeMap<&'static str, usize> = BTreeMap::new();
    for e in &entries {
        *by_tier.entry(e.tier).or_insert(0) += 1;
    }
    let summary = CatalogSummary {
        entries: entries.len(),
        by_tier,
        hard_floor: entries.iter().filter(|e| e.hard_floor).count(),
        overridden: entries
            .iter()
            .filter(|e| e.tier_source == "override")
            .count(),
        denied_flag_entries: entries
            .iter()
            .filter(|e| !e.denied_flags.is_empty())
            .count(),
        required_flag_entries: entries
            .iter()
            .filter(|e| !e.required_flags.is_empty())
            .count(),
    };
    CatalogResponse {
        catalog_version: CATALOG_VERSION,
        tool: tool.to_string(),
        tools: cfg.tools().to_vec(),
        summary,
        entries,
        bins,
    }
}

/// Strong ETag of a response body.
fn etag_of(body: &[u8]) -> String {
    let digest = hex::encode(Sha256::digest(body));
    format!("\"{}\"", &digest[..32])
}

/// `If-None-Match` matches `etag` (list form and `*` supported; weak
/// comparison per RFC 9110 §13.1.2).
fn if_none_match_hits(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().trim_start_matches("W/"))
        .any(|t| t == "*" || t == etag)
}

pub async fn list_catalog(
    State(state): State<Arc<AppState>>,
    Extension(op): Extension<OperatorIdentity>,
    Query(q): Query<CatalogQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    require_role(&op, OperatorRole::Viewer)?;
    let cfg = central_shell_tool_config();
    let tool =
        match q.tool.as_deref().map(str::trim) {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => cfg.tools().first().cloned().ok_or_else(|| {
                ApiError(AgentumError::Config("no shell tools configured".into()))
            })?,
        };
    if !cfg.is_shell_tool(&tool) {
        return Err(ApiError(AgentumError::Config(format!(
            "tool `{tool}` is not a configured shell tool"
        ))));
    }
    // Fail-closed: without the tenant's overrides the effective tiers would
    // be wrong (an override can RAISE a tier), so refuse rather than show
    // catalog tiers as effective.
    // Task M #6: 503 + a generic message; the sqlx error is logged only.
    let overrides =
        match crate::shell_tiers::load_override_map(&state.workspaces_pg_pool, &op.tenant_id).await
        {
            Ok(o) => o,
            Err(e) => {
                tracing::error!(
                    tenant_id = %op.tenant_id,
                    error = %e,
                    "shell catalog: tenant override read failed"
                );
                return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "error": "shell_catalog_unavailable",
                    "message": "The command catalog is temporarily unavailable. Try again shortly.",
                })),
            )
                .into_response());
            }
        };
    let resp = build_catalog(&cfg, &tool, overrides);
    let body = serde_json::to_vec(&resp).map_err(AgentumError::Serialization)?;
    let etag = etag_of(&body);
    let etag_value = HeaderValue::from_str(&etag)
        .map_err(|e| ApiError(AgentumError::Config(format!("etag header: {e}"))))?;
    let cache = HeaderValue::from_static("private, no-cache");
    if if_none_match_hits(&headers, &etag) {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag_value), (header::CACHE_CONTROL, cache)],
        )
            .into_response());
    }
    Ok((
        StatusCode::OK,
        [
            (header::ETAG, etag_value),
            (header::CACHE_CONTROL, cache),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ],
        body,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(pred: impl Fn(&agentum_llm_filter::CatalogEntry) -> bool) -> String {
        let e = catalog_entries().find(|e| pred(e)).expect("catalog entry");
        format!("tool:bash:{}", e.action_suffix())
    }

    #[test]
    fn lists_every_catalog_entry_with_catalog_tiers_by_default() {
        let cfg = ShellToolConfig::default();
        let c = build_catalog(&cfg, "bash", HashMap::new());
        assert_eq!(c.catalog_version, CATALOG_VERSION);
        assert_eq!(c.entries.len(), catalog_entries().count());
        assert!(c.entries.iter().all(|e| e.tier_source == "catalog"));
        assert!(c
            .entries
            .iter()
            .all(|e| e.catalogued && e.rationale.is_some()));
        assert_eq!(c.summary.overridden, 0);
        // Hard floor entries are reported as such and always High.
        let floor = c.entries.iter().find(|e| e.hard_floor).expect("floor");
        assert_eq!(floor.tier, "high");
        // `journalctl` requires `--no-pager` and its example satisfies it.
        if let Some(j) = c
            .entries
            .iter()
            .find(|e| e.action == "tool:bash:journalctl")
        {
            assert!(j
                .required_flags
                .iter()
                .any(|r| r.any_of.iter().any(|f| f == "--no-pager")));
            assert!(j
                .example_command
                .as_deref()
                .is_some_and(|x| x.contains("--no-pager")));
        }
        // Bins group verbs; every entry is reachable from `bins`.
        let reachable: usize = c
            .bins
            .iter()
            .map(|b| b.verbs.len() + usize::from(b.bin_action.is_some()))
            .sum();
        assert_eq!(reachable, c.entries.len());
        assert_eq!(c.summary.entries, c.entries.len());
        assert_eq!(c.summary.by_tier.values().sum::<usize>(), c.entries.len());
    }

    #[test]
    fn overrides_apply_except_on_hard_floor_and_foreign_tools() {
        let cfg = ShellToolConfig::default();
        let medium = first(|e| e.tier == Tier::Medium && !e.hard_floor);
        let floor = first(|e| e.hard_floor);
        let mut ov = HashMap::new();
        ov.insert(medium.clone(), Tier::Low);
        ov.insert(floor.clone(), Tier::Low);
        ov.insert("tool:github:cat".to_string(), Tier::Low);
        ov.insert("tool:bash:mytool".to_string(), Tier::Medium);
        ov.insert("tool:bash:*".to_string(), Tier::Low);
        let c = build_catalog(&cfg, "bash", ov);
        let m = c
            .entries
            .iter()
            .find(|e| e.action == medium)
            .expect("medium");
        assert_eq!(
            (m.tier, m.catalog_tier, m.tier_source),
            ("low", "medium", "override")
        );
        let f = c.entries.iter().find(|e| e.action == floor).expect("floor");
        assert_eq!((f.tier, f.tier_source), ("high", "catalog"));
        // Uncatalogued override of THIS tool is listed; others are not.
        let u = c
            .entries
            .iter()
            .find(|e| e.action == "tool:bash:mytool")
            .expect("uncatalogued override");
        assert!(!u.catalogued);
        assert_eq!(
            (u.tier, u.catalog_tier, u.tier_source),
            ("medium", "unknown", "override")
        );
        assert!(u.example_command.is_none());
        assert!(!c.entries.iter().any(|e| e.action.contains('*')));
        assert!(!c
            .entries
            .iter()
            .any(|e| e.action.starts_with("tool:github")));
        assert_eq!(c.summary.overridden, 2);
        assert_eq!(c.entries.len(), catalog_entries().count() + 1);
    }

    #[test]
    fn etag_changes_with_overrides_and_if_none_match_is_honoured() {
        let cfg = ShellToolConfig::default();
        let a = serde_json::to_vec(&build_catalog(&cfg, "bash", HashMap::new())).unwrap();
        let mut ov = HashMap::new();
        ov.insert(
            first(|e| e.tier == Tier::Medium && !e.hard_floor),
            Tier::Low,
        );
        let b = serde_json::to_vec(&build_catalog(&cfg, "bash", ov)).unwrap();
        assert_ne!(etag_of(&a), etag_of(&b));
        assert_eq!(etag_of(&a), etag_of(&a.clone()));
        let tag = etag_of(&a);
        let mut h = HeaderMap::new();
        h.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_str(&format!("\"x\", W/{tag}")).unwrap(),
        );
        assert!(if_none_match_hits(&h, &tag));
        assert!(!if_none_match_hits(&h, &etag_of(&b)));
        assert!(!if_none_match_hits(&HeaderMap::new(), &tag));
    }
}
