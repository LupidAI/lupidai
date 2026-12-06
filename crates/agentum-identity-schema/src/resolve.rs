//! AGN-2a: pure, sync dimension resolver for the R22 plane. Applies the
//! schema's derived templates, `when_missing` defaults, and enum validation to
//! an incoming (context+header) dimension map — WITHOUT any framework knowledge
//! and WITHOUT enrichment webhooks (those are pre-resolved centrally; PDP stays
//! DB-free, L01). Parity target: `sdk/typescript/src/instrumentation/resolve-dimensions.ts`.

use crate::derive::DerivedTemplate;
use std::collections::{BTreeMap, HashMap};

/// Schema-projected inputs (all shipped in the EnforcementBundle by AGN-2b/2c).
pub struct ResolverInputs<'a> {
    /// dimension name → raw derived template text (Source::Derived only; enrichment excluded).
    pub derived_templates: &'a HashMap<String, String>,
    /// dimension name → static fallback value (the DerivedOp::Default arg / when_missing:default).
    pub dimension_defaults: &'a HashMap<String, String>,
    /// dimension name → allowed enum values (union of Source::Derived.enum_values + Cedar.enum_values).
    pub enum_vocab: &'a HashMap<String, Vec<String>>,
}

/// Resolve declared dimensions in place. Order (identity-schema §6, minus PII
/// [applied later by the caller] and enrichment [excluded]):
///   1. Derived: eval each derived template over the current map. Fixpoint —
///      repeat until stable or `derived_templates.len()` passes (validation
///      guarantees only-earlier refs + no cycles, so this converges); empty
///      eval result leaves the dim absent.
///   2. Defaults: for any dim with a declared default that is still empty/absent,
///      substitute the default.
///   3. Enum: for any dim with an enum vocab whose value is NOT in the vocab,
///      substitute the default if it IS in the vocab, else REMOVE the dim (Cedar
///      sees the attribute as absent rather than a bogus value — fail-safe).
///
/// Never panics. Empty inputs → no change (exact current behavior).
pub fn resolve_dimensions(inputs: &ResolverInputs, dims: &mut BTreeMap<String, String>) {
    // 1. Derived (bounded fixpoint).
    if !inputs.derived_templates.is_empty() {
        let max_passes = inputs.derived_templates.len().max(1);
        for _ in 0..max_passes {
            let mut changed = false;
            for (name, tmpl_src) in inputs.derived_templates {
                if let Ok(t) = DerivedTemplate::parse(tmpl_src) {
                    let v = t.eval(dims);
                    if !v.is_empty() && dims.get(name) != Some(&v) {
                        dims.insert(name.clone(), v);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
    // 2. Defaults.
    for (name, def) in inputs.dimension_defaults {
        let empty = dims.get(name).map(|v| v.is_empty()).unwrap_or(true);
        if empty && !def.is_empty() {
            dims.insert(name.clone(), def.clone());
        }
    }
    // 3. Enum validation.
    for (name, vocab) in inputs.enum_vocab {
        if let Some(val) = dims.get(name).cloned() {
            if !vocab.iter().any(|v| v == &val) {
                match inputs.dimension_defaults.get(name) {
                    Some(def) if vocab.iter().any(|v| v == def) => {
                        dims.insert(name.clone(), def.clone());
                    }
                    _ => {
                        dims.remove(name);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(
        derived_templates: &'a HashMap<String, String>,
        dimension_defaults: &'a HashMap<String, String>,
        enum_vocab: &'a HashMap<String, Vec<String>>,
    ) -> ResolverInputs<'a> {
        ResolverInputs {
            derived_templates,
            dimension_defaults,
            enum_vocab,
        }
    }

    #[test]
    fn derived_regex_extract_email_to_domain() {
        let mut derived = HashMap::new();
        derived.insert(
            "customer_id".to_string(),
            r#"${end_user_email | regex_extract "@(.+)$" | lowercase}"#.to_string(),
        );
        let defaults = HashMap::new();
        let vocab = HashMap::new();
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        dims.insert("end_user_email".to_string(), "Alice@Acme.COM".to_string());
        resolve_dimensions(&ins, &mut dims);
        assert_eq!(
            dims.get("customer_id").map(String::as_str),
            Some("acme.com")
        );
    }

    #[test]
    fn default_substitution() {
        let derived = HashMap::new();
        let mut defaults = HashMap::new();
        defaults.insert("user_tier".to_string(), "free".to_string());
        let vocab = HashMap::new();
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        resolve_dimensions(&ins, &mut dims);
        assert_eq!(dims.get("user_tier").map(String::as_str), Some("free"));
    }

    #[test]
    fn enum_accept() {
        let derived = HashMap::new();
        let defaults = HashMap::new();
        let mut vocab = HashMap::new();
        vocab.insert(
            "user_tier".to_string(),
            vec![
                "free".to_string(),
                "pro".to_string(),
                "team".to_string(),
                "enterprise".to_string(),
            ],
        );
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        dims.insert("user_tier".to_string(), "pro".to_string());
        resolve_dimensions(&ins, &mut dims);
        assert_eq!(dims.get("user_tier").map(String::as_str), Some("pro"));
    }

    #[test]
    fn enum_reject_falls_back_to_valid_default() {
        let derived = HashMap::new();
        let mut defaults = HashMap::new();
        defaults.insert("user_tier".to_string(), "free".to_string());
        let mut vocab = HashMap::new();
        vocab.insert(
            "user_tier".to_string(),
            vec![
                "free".to_string(),
                "pro".to_string(),
                "team".to_string(),
                "enterprise".to_string(),
            ],
        );
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        dims.insert("user_tier".to_string(), "platinum".to_string());
        resolve_dimensions(&ins, &mut dims);
        assert_eq!(dims.get("user_tier").map(String::as_str), Some("free"));
    }

    #[test]
    fn enum_reject_no_valid_default_removes_dim() {
        let derived = HashMap::new();
        let defaults = HashMap::new();
        let mut vocab = HashMap::new();
        vocab.insert(
            "user_tier".to_string(),
            vec![
                "free".to_string(),
                "pro".to_string(),
                "team".to_string(),
                "enterprise".to_string(),
            ],
        );
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        dims.insert("user_tier".to_string(), "platinum".to_string());
        resolve_dimensions(&ins, &mut dims);
        assert!(!dims.contains_key("user_tier"));
    }

    #[test]
    fn empty_inputs_are_noop() {
        let derived = HashMap::new();
        let defaults = HashMap::new();
        let vocab = HashMap::new();
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        dims.insert("existing".to_string(), "value".to_string());
        let before = dims.clone();
        resolve_dimensions(&ins, &mut dims);
        assert_eq!(dims, before);
    }

    #[test]
    fn derived_default_op_when_referenced_dim_absent() {
        let mut derived = HashMap::new();
        derived.insert("y".to_string(), r#"${x | default "anon"}"#.to_string());
        let defaults = HashMap::new();
        let vocab = HashMap::new();
        let ins = inputs(&derived, &defaults, &vocab);

        let mut dims = BTreeMap::new();
        resolve_dimensions(&ins, &mut dims);
        assert_eq!(dims.get("y").map(String::as_str), Some("anon"));
    }
}
