//! YAML/JSON parser entry points and the 10 validation rules.
//!
//! Rules 7 and 8 are install-time, two-schema diffs and
//! live in [`AgentSchema::diff_against`] — `validate()` only runs rules 1–6
//! and 9–10.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::derive::DerivedTemplate;
use crate::error::SchemaError;
use crate::schema::{AgentSchema, CedarType, PiiMode};
use crate::source::Source;

/// Diff between a candidate schema and its current installed version.
///
/// Returned by [`AgentSchema::diff_against`]. Used by the install API to
/// drive rule 7 (no dimension delete within 30d of last emit) and rule 8
/// (scoping change requires a migration plan).
///
/// `scoping_changed` carries `(old, new)` only when the scoping dimension name
/// actually moved across versions. A schema with no prior install (i.e.
/// `diff_against(None)`) will have `scoping_changed = None` and every dim in
/// `added_dimensions`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchemaDiff {
    /// Dimensions present in `self` but not in `current`.
    pub added_dimensions: Vec<String>,
    /// Dimensions present in `current` but not in `self`.
    pub removed_dimensions: Vec<String>,
    /// Dimensions with the same `name` in both schemas but different `Dimension` shape.
    pub modified_dimensions: Vec<String>,
    /// `(old_scoping, new_scoping)` — `None` if both schemas have the same
    /// `scoping_dimension` value (including both being `None`).
    pub scoping_changed: Option<(Option<String>, Option<String>)>,
}

impl AgentSchema {
    /// Parse a YAML manifest into a validated [`AgentSchema`].
    ///
    /// This is the entry point for `lupid revision validate`. Errors
    /// surface as [`SchemaError::Yaml`] (deserialisation) or one of the
    /// validation variants.
    pub fn parse(yaml: &str) -> Result<Self, SchemaError> {
        let raw: Self = serde_yaml::from_str(yaml)?;
        raw.validate()?;
        Ok(raw)
    }

    /// Parse a JSON `Value` (as received by `POST /v1/agents/:agent_id/schema`
    /// and `…/schema/validate`) into a validated [`AgentSchema`].
    ///
    /// Shape errors are surfaced as [`SchemaError::Validation`] with a JSON
    /// pointer-style field path embedded (via `serde_path_to_error`), so an
    /// operator sees `json at `dimensions[0].source.path`: missing field ...`
    /// instead of a path-less serde message.
    pub fn parse_value(v: serde_json::Value) -> Result<Self, SchemaError> {
        let raw: Self = serde_path_to_error::deserialize(v).map_err(|e| {
            SchemaError::Validation(format!("json at `{}`: {}", e.path(), e.inner()))
        })?;
        raw.validate()?;
        Ok(raw)
    }

    /// Run the 10 validation rules in order.
    ///
    /// Rules 7 and 8 are install-time only — they require comparison against a
    /// previously installed schema and a ClickHouse last-seen probe. They live
    /// on [`Self::diff_against`].
    pub fn validate(&self) -> Result<(), SchemaError> {
        self.rule_1_scoping_exactly_one()?;
        self.rule_2_dimension_names()?;
        self.rule_3_cedar_attribute_uniqueness()?;
        self.rule_4_clickhouse_columns_unique_and_prefixed()?;
        self.rule_5_derived_references_earlier_only()?;
        self.rule_6_enrichment_ref_resolvable()?;
        self.rule_9_pii_must_declare_cedar()?;
        self.rule_10_materialized_count()?;
        self.rule_11_role_dimensions()?;
        Ok(())
    }

    /// Install-time diff between `self` (the candidate) and `current` (the
    /// previously installed schema, or `None` for a first install).
    ///
    /// **Signature note:** Takes `Option<&AgentSchema>` — NOT
    /// `Option<&StoredAgentSchema>`. The stored type lives in
    /// `agentum-identity` and `agentum-identity-schema` must not depend on
    /// it (would create a cycle). The install path deserialises
    /// `stored.definition` into a `AgentSchema` first.
    ///
    /// Does NOT call `validate()` on either side; callers are expected to
    /// have validated `self` already and the stored version is trusted
    /// (the "trust the DB" contract).
    pub fn diff_against(&self, current: Option<&AgentSchema>) -> SchemaDiff {
        let new_names: BTreeSet<&str> = self.dimensions.iter().map(|d| d.name.as_str()).collect();

        match current {
            None => {
                let scoping_changed = if self.scoping_dimension.is_some() {
                    Some((None, self.scoping_dimension.clone()))
                } else {
                    None
                };
                SchemaDiff {
                    added_dimensions: self.dimensions.iter().map(|d| d.name.clone()).collect(),
                    removed_dimensions: Vec::new(),
                    modified_dimensions: Vec::new(),
                    scoping_changed,
                }
            }
            Some(prev) => {
                let prev_names: BTreeSet<&str> =
                    prev.dimensions.iter().map(|d| d.name.as_str()).collect();

                let added_dimensions: Vec<String> = new_names
                    .difference(&prev_names)
                    .map(|s| s.to_string())
                    .collect();
                let removed_dimensions: Vec<String> = prev_names
                    .difference(&new_names)
                    .map(|s| s.to_string())
                    .collect();

                let mut modified_dimensions = Vec::new();
                for new_dim in &self.dimensions {
                    if let Some(old_dim) = prev.dimensions.iter().find(|d| d.name == new_dim.name) {
                        if old_dim != new_dim {
                            modified_dimensions.push(new_dim.name.clone());
                        }
                    }
                }

                let scoping_changed = if self.scoping_dimension != prev.scoping_dimension {
                    Some((
                        prev.scoping_dimension.clone(),
                        self.scoping_dimension.clone(),
                    ))
                } else {
                    None
                };

                SchemaDiff {
                    added_dimensions,
                    removed_dimensions,
                    modified_dimensions,
                    scoping_changed,
                }
            }
        }
    }

    // -- Rule implementations --------------------------------------------------

    /// Rule 1 — exactly zero or one `scoping: true`; if one, it must match
    /// `scoping_dimension`.
    fn rule_1_scoping_exactly_one(&self) -> Result<(), SchemaError> {
        let scoping: Vec<&str> = self
            .dimensions
            .iter()
            .filter(|d| d.scoping)
            .map(|d| d.name.as_str())
            .collect();

        if scoping.len() > 1 {
            return Err(SchemaError::MultipleScopingDimensions);
        }

        match (scoping.first(), self.scoping_dimension.as_deref()) {
            (Some(name), Some(declared)) if *name != declared => {
                Err(SchemaError::UnknownScopingDimension(declared.to_string()))
            }
            (Some(name), None) => {
                // dim flagged scoping but no top-level declaration: fold into
                // "unknown scoping dimension" with the dim's own name so the
                // operator sees the mismatch.
                Err(SchemaError::UnknownScopingDimension(name.to_string()))
            }
            (None, Some(declared)) => {
                Err(SchemaError::UnknownScopingDimension(declared.to_string()))
            }
            _ => Ok(()),
        }
    }

    /// Rule 2 — dimension names match `^[a-z][a-z0-9_]{0,31}$`.
    fn rule_2_dimension_names(&self) -> Result<(), SchemaError> {
        let re = dimension_name_regex();
        for dim in &self.dimensions {
            if !re.is_match(&dim.name) {
                return Err(SchemaError::InvalidDimensionName(dim.name.clone()));
            }
        }
        Ok(())
    }

    /// Rule 3 — cedar attribute uniqueness across all dimensions.
    fn rule_3_cedar_attribute_uniqueness(&self) -> Result<(), SchemaError> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for dim in &self.dimensions {
            if let Some(c) = &dim.cedar {
                if !seen.insert(c.attribute.as_str()) {
                    return Err(SchemaError::DuplicateCedarAttribute(c.attribute.clone()));
                }
            }
        }
        Ok(())
    }

    /// Rule 4 — ClickHouse columns: unique, and prefixed `dim_`.
    fn rule_4_clickhouse_columns_unique_and_prefixed(&self) -> Result<(), SchemaError> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for dim in &self.dimensions {
            if let Some(h) = &dim.clickhouse {
                if !h.column.starts_with("dim_") {
                    return Err(SchemaError::InvalidClickhouseColumnPrefix(h.column.clone()));
                }
                if !seen.insert(h.column.as_str()) {
                    return Err(SchemaError::DuplicateClickhouseColumn(h.column.clone()));
                }
            }
        }
        Ok(())
    }

    /// Rule 5 — derived templates may only reference dimensions declared
    /// earlier; this naturally rejects cycles and self-references.
    fn rule_5_derived_references_earlier_only(&self) -> Result<(), SchemaError> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for dim in &self.dimensions {
            if let Source::Derived { template, .. } = &dim.source {
                let parsed = DerivedTemplate::parse(template)?;
                for refname in parsed.referenced_dimensions() {
                    if !seen.contains(refname) {
                        return Err(SchemaError::DerivedReferenceMissing(refname.to_string()));
                    }
                }
            }
            seen.insert(dim.name.as_str());
        }
        Ok(())
    }

    /// Rule 6 — `enrichment_ref` must be defined in `enrichments`.
    fn rule_6_enrichment_ref_resolvable(&self) -> Result<(), SchemaError> {
        for dim in &self.dimensions {
            if let Source::Enrichment { enrichment_ref } = &dim.source {
                if !self.enrichments.contains_key(enrichment_ref) {
                    return Err(SchemaError::UnknownEnrichmentRef(enrichment_ref.clone()));
                }
            }
        }
        Ok(())
    }

    /// Rule 9 — `pii: hash | tokenize` must declare a cedar attribute (existence)
    /// AND the cedar binding's type must be `String` (type-match).
    ///
    /// The existence check is the primary invariant; the type check follows.
    fn rule_9_pii_must_declare_cedar(&self) -> Result<(), SchemaError> {
        for dim in &self.dimensions {
            let masked = matches!(dim.pii, PiiMode::Hash | PiiMode::Tokenize);
            if !masked {
                continue;
            }
            match &dim.cedar {
                None => {
                    return Err(SchemaError::PiiRequiresCedarAttribute {
                        dimension: dim.name.clone(),
                        pii: dim.pii,
                    });
                }
                Some(c) if c.cedar_type != CedarType::String => {
                    return Err(SchemaError::PiiCedarTypeMismatch {
                        dimension: dim.name.clone(),
                        pii: dim.pii,
                        cedar_type: c.cedar_type,
                    });
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Rule 10 — total materialized dimensions ≤ 24.
    ///
    /// A dimension without a `clickhouse` block does NOT count — it has no
    /// column at all (Rule 4 only fires when a block is present).
    fn rule_10_materialized_count(&self) -> Result<(), SchemaError> {
        let count = self
            .dimensions
            .iter()
            .filter(|d| {
                d.clickhouse
                    .as_ref()
                    .map(|h| h.materialized)
                    .unwrap_or(false)
            })
            .count();
        if count > 24 {
            return Err(SchemaError::TooManyMaterialized(count));
        }
        Ok(())
    }

    /// Rule 11 (US-2) — dimension role uniqueness + display readability.
    ///
    /// - At most ONE dimension may set `identity_key: true` (the canonical
    ///   individual-user key; feeds R4 canonicalization).
    /// - At most ONE dimension may set `display: true` (the human-readable
    ///   name; feeds R1).
    /// - A `display: true` dimension whose `pii` is `hash` or `drop` is
    ///   rejected: a hashed/dropped name is useless for display. `none` or
    ///   `tokenize` are acceptable (D6: display is stored centrally-reversible).
    ///
    /// Behavior-neutral: these roles are validated + projected into the bundle
    /// but NOT yet consumed at ingest (US-3).
    fn rule_11_role_dimensions(&self) -> Result<(), SchemaError> {
        let identity_key_count = self.dimensions.iter().filter(|d| d.identity_key).count();
        if identity_key_count > 1 {
            return Err(SchemaError::MultipleIdentityKeyDimensions);
        }

        let display_count = self.dimensions.iter().filter(|d| d.display).count();
        if display_count > 1 {
            return Err(SchemaError::MultipleDisplayDimensions);
        }

        for dim in &self.dimensions {
            if dim.display && matches!(dim.pii, PiiMode::Hash | PiiMode::Drop) {
                return Err(SchemaError::DisplayDimensionNotReadable(dim.name.clone()));
            }
        }
        Ok(())
    }
}

fn dimension_name_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Safe: literal regex; verified by the rule_2 tests below.
        #[allow(clippy::expect_used)]
        Regex::new(r"^[a-z][a-z0-9_]{0,31}$").expect("static regex must compile")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::PiiMode;

    // -------- Rule 1: scoping --------------------------------------------------

    const SCHEMA_NO_SCOPING: &str = r#"
version: 1
dimensions:
  - name: bot_id
    source: { kind: context, path: bot_id }
"#;

    #[test]
    fn rule1_zero_scoping_ok() {
        AgentSchema::parse(SCHEMA_NO_SCOPING).expect("no scoping dim is valid");
    }

    const SCHEMA_ONE_SCOPING_MATCHED: &str = r#"
version: 1
scoping_dimension: account_id
dimensions:
  - name: account_id
    source: { kind: context, path: account_id }
    scoping: true
"#;

    #[test]
    fn rule1_one_scoping_matched_ok() {
        AgentSchema::parse(SCHEMA_ONE_SCOPING_MATCHED).expect("matched scoping dim is valid");
    }

    const SCHEMA_ONE_SCOPING_MISMATCHED: &str = r#"
version: 1
scoping_dimension: bot_id
dimensions:
  - name: account_id
    source: { kind: context, path: account_id }
    scoping: true
"#;

    #[test]
    fn rule1_one_scoping_mismatched_errors() {
        let err = AgentSchema::parse(SCHEMA_ONE_SCOPING_MISMATCHED).unwrap_err();
        assert!(
            matches!(err, SchemaError::UnknownScopingDimension(ref n) if n == "bot_id"),
            "got: {err}"
        );
    }

    const SCHEMA_TWO_SCOPING: &str = r#"
version: 1
scoping_dimension: account_id
dimensions:
  - name: account_id
    source: { kind: context, path: account_id }
    scoping: true
  - name: bot_id
    source: { kind: context, path: bot_id }
    scoping: true
"#;

    #[test]
    fn rule1_two_scoping_errors() {
        let err = AgentSchema::parse(SCHEMA_TWO_SCOPING).unwrap_err();
        assert!(
            matches!(err, SchemaError::MultipleScopingDimensions),
            "got: {err}"
        );
    }

    // -------- Rule 11 (US-2): identity_key + display roles -------------------

    const SCHEMA_IDENTITY_KEY_AND_DISPLAY_OK: &str = r#"
version: 1
dimensions:
  - name: user_email
    source: { kind: context, path: user_email }
    identity_key: true
  - name: user_name
    source: { kind: context, path: user_name }
    display: true
"#;

    #[test]
    fn rule11_identity_key_and_display_ok_and_resolve() {
        let s = AgentSchema::parse(SCHEMA_IDENTITY_KEY_AND_DISPLAY_OK)
            .expect("one identity_key + one display is valid");
        let ik = s
            .dimensions
            .iter()
            .find(|d| d.identity_key)
            .expect("identity_key dim present");
        assert_eq!(ik.name, "user_email");
        assert!(!ik.display);
        let disp = s
            .dimensions
            .iter()
            .find(|d| d.display)
            .expect("display dim present");
        assert_eq!(disp.name, "user_name");
        assert!(!disp.identity_key);
    }

    const SCHEMA_TWO_IDENTITY_KEYS: &str = r#"
version: 1
dimensions:
  - name: user_email
    source: { kind: context, path: user_email }
    identity_key: true
  - name: user_id
    source: { kind: context, path: user_id }
    identity_key: true
"#;

    #[test]
    fn rule11_two_identity_keys_errors() {
        let err = AgentSchema::parse(SCHEMA_TWO_IDENTITY_KEYS).unwrap_err();
        assert!(
            matches!(err, SchemaError::MultipleIdentityKeyDimensions),
            "got: {err}"
        );
    }

    const SCHEMA_TWO_DISPLAY: &str = r#"
version: 1
dimensions:
  - name: user_name
    source: { kind: context, path: user_name }
    display: true
  - name: display_name
    source: { kind: context, path: display_name }
    display: true
"#;

    #[test]
    fn rule11_two_display_errors() {
        let err = AgentSchema::parse(SCHEMA_TWO_DISPLAY).unwrap_err();
        assert!(
            matches!(err, SchemaError::MultipleDisplayDimensions),
            "got: {err}"
        );
    }

    // `display` + `pii: hash` — a hashed name is useless for display. A valid
    // cedar String binding is supplied so this clears rule 9 (pii-requires-cedar)
    // and is rejected specifically by rule 11.
    const SCHEMA_DISPLAY_PII_HASH: &str = r#"
version: 1
dimensions:
  - name: user_name
    source: { kind: context, path: user_name }
    display: true
    pii: hash
    cedar: { attribute: user_name, cedar_type: String }
"#;

    #[test]
    fn rule11_display_pii_hash_errors() {
        let err = AgentSchema::parse(SCHEMA_DISPLAY_PII_HASH).unwrap_err();
        assert!(
            matches!(err, SchemaError::DisplayDimensionNotReadable(ref n) if n == "user_name"),
            "got: {err}"
        );
    }

    // `display` + `pii: tokenize` is acceptable (D6: display stored
    // centrally-reversible). Cedar String binding supplied for rule 9.
    const SCHEMA_DISPLAY_PII_TOKENIZE_OK: &str = r#"
version: 1
dimensions:
  - name: user_name
    source: { kind: context, path: user_name }
    display: true
    pii: tokenize
    cedar: { attribute: user_name, cedar_type: String }
"#;

    #[test]
    fn rule11_display_pii_tokenize_ok() {
        AgentSchema::parse(SCHEMA_DISPLAY_PII_TOKENIZE_OK)
            .expect("display + pii:tokenize is valid");
    }

    // Backward-compat: a schema declaring neither role parses and both flags
    // are false on every dimension.
    #[test]
    fn rule11_neither_role_backward_compat() {
        let s = AgentSchema::parse(SCHEMA_OK_NAME).expect("no-role schema is valid");
        assert!(s.dimensions.iter().all(|d| !d.identity_key && !d.display));
    }

    // -------- Rule 2: dimension names ----------------------------------------

    const SCHEMA_UPPER_NAME: &str = r#"
version: 1
dimensions:
  - name: Account_ID
    source: { kind: context, path: x }
"#;

    #[test]
    fn rule2_upper_case_name_errors() {
        let err = AgentSchema::parse(SCHEMA_UPPER_NAME).unwrap_err();
        assert!(
            matches!(err, SchemaError::InvalidDimensionName(ref n) if n == "Account_ID"),
            "got: {err}"
        );
    }

    const SCHEMA_UNDERSCORE_PREFIX: &str = r#"
version: 1
dimensions:
  - name: _x
    source: { kind: context, path: x }
"#;

    #[test]
    fn rule2_underscore_prefix_errors() {
        let err = AgentSchema::parse(SCHEMA_UNDERSCORE_PREFIX).unwrap_err();
        assert!(
            matches!(err, SchemaError::InvalidDimensionName(ref n) if n == "_x"),
            "got: {err}"
        );
    }

    const SCHEMA_LONG_NAME: &str = r#"
version: 1
dimensions:
  - name: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    source: { kind: context, path: x }
"#;

    #[test]
    fn rule2_33_char_name_errors() {
        let err = AgentSchema::parse(SCHEMA_LONG_NAME).unwrap_err();
        assert!(
            matches!(err, SchemaError::InvalidDimensionName(_)),
            "got: {err}"
        );
    }

    const SCHEMA_OK_NAME: &str = r#"
version: 1
dimensions:
  - name: bot_id
    source: { kind: context, path: bot_id }
"#;

    #[test]
    fn rule2_lowercase_name_ok() {
        AgentSchema::parse(SCHEMA_OK_NAME).expect("snake_case name is valid");
    }

    // -------- Rule 3: cedar attribute uniqueness -----------------------------

    const SCHEMA_DUPLICATE_CEDAR: &str = r#"
version: 1
dimensions:
  - name: a
    source: { kind: context, path: a }
    cedar: { attribute: account, cedar_type: String }
  - name: b
    source: { kind: context, path: b }
    cedar: { attribute: account, cedar_type: String }
"#;

    #[test]
    fn rule3_duplicate_cedar_attribute_errors() {
        let err = AgentSchema::parse(SCHEMA_DUPLICATE_CEDAR).unwrap_err();
        assert!(
            matches!(err, SchemaError::DuplicateCedarAttribute(ref n) if n == "account"),
            "got: {err}"
        );
    }

    // -------- Rule 4: clickhouse columns -------------------------------------

    const SCHEMA_BAD_CH_PREFIX: &str = r#"
version: 1
dimensions:
  - name: a
    source: { kind: context, path: a }
    clickhouse: { column: account_id }
"#;

    #[test]
    fn rule4_missing_dim_prefix_errors() {
        let err = AgentSchema::parse(SCHEMA_BAD_CH_PREFIX).unwrap_err();
        assert!(
            matches!(err, SchemaError::InvalidClickhouseColumnPrefix(ref n) if n == "account_id"),
            "got: {err}"
        );
    }

    const SCHEMA_DUP_CH_COLUMN: &str = r#"
version: 1
dimensions:
  - name: a
    source: { kind: context, path: a }
    clickhouse: { column: dim_x }
  - name: b
    source: { kind: context, path: b }
    clickhouse: { column: dim_x }
"#;

    #[test]
    fn rule4_duplicate_column_errors() {
        let err = AgentSchema::parse(SCHEMA_DUP_CH_COLUMN).unwrap_err();
        assert!(
            matches!(err, SchemaError::DuplicateClickhouseColumn(ref n) if n == "dim_x"),
            "got: {err}"
        );
    }

    // -------- Rule 5: derived references -------------------------------------

    const SCHEMA_DERIVED_FORWARD_REF: &str = r#"
version: 1
dimensions:
  - name: b
    source: { kind: derived, template: '${a}' }
  - name: a
    source: { kind: context, path: a }
"#;

    #[test]
    fn rule5_forward_reference_errors() {
        let err = AgentSchema::parse(SCHEMA_DERIVED_FORWARD_REF).unwrap_err();
        assert!(
            matches!(err, SchemaError::DerivedReferenceMissing(ref n) if n == "a"),
            "got: {err}"
        );
    }

    const SCHEMA_DERIVED_SELF_REF: &str = r#"
version: 1
dimensions:
  - name: a
    source: { kind: derived, template: '${a}' }
"#;

    #[test]
    fn rule5_self_reference_errors() {
        let err = AgentSchema::parse(SCHEMA_DERIVED_SELF_REF).unwrap_err();
        assert!(
            matches!(err, SchemaError::DerivedReferenceMissing(ref n) if n == "a"),
            "got: {err}"
        );
    }

    const SCHEMA_DERIVED_TWO_CYCLE: &str = r#"
version: 1
dimensions:
  - name: a
    source: { kind: derived, template: '${b}' }
  - name: b
    source: { kind: derived, template: '${a}' }
"#;

    #[test]
    fn rule5_two_cycle_errors() {
        let err = AgentSchema::parse(SCHEMA_DERIVED_TWO_CYCLE).unwrap_err();
        // `a` is declared first and references `b` which has not yet been seen.
        assert!(
            matches!(err, SchemaError::DerivedReferenceMissing(ref n) if n == "b"),
            "got: {err}"
        );
    }

    // -------- Rule 6: enrichment_ref -----------------------------------------

    const SCHEMA_BAD_ENRICHMENT_REF: &str = r#"
version: 1
dimensions:
  - name: x
    source: { kind: enrichment, enrichment_ref: classify_xyz }
"#;

    #[test]
    fn rule6_unknown_enrichment_ref_errors() {
        let err = AgentSchema::parse(SCHEMA_BAD_ENRICHMENT_REF).unwrap_err();
        assert!(
            matches!(err, SchemaError::UnknownEnrichmentRef(ref n) if n == "classify_xyz"),
            "got: {err}"
        );
    }

    // -------- Rule 9: pii requires cedar + correct type ----------------------

    const SCHEMA_PII_HASH_NO_CEDAR: &str = r#"
version: 1
dimensions:
  - name: u
    source: { kind: context, path: u }
    pii: hash
"#;

    #[test]
    fn rule9_pii_hash_no_cedar_errors() {
        let err = AgentSchema::parse(SCHEMA_PII_HASH_NO_CEDAR).unwrap_err();
        assert!(
            matches!(
                err,
                SchemaError::PiiRequiresCedarAttribute { ref dimension, pii: PiiMode::Hash } if dimension == "u"
            ),
            "got: {err}"
        );
    }

    const SCHEMA_PII_TOKENIZE_NO_CEDAR: &str = r#"
version: 1
dimensions:
  - name: u
    source: { kind: context, path: u }
    pii: tokenize
"#;

    #[test]
    fn rule9_pii_tokenize_no_cedar_errors() {
        let err = AgentSchema::parse(SCHEMA_PII_TOKENIZE_NO_CEDAR).unwrap_err();
        assert!(
            matches!(
                err,
                SchemaError::PiiRequiresCedarAttribute { ref dimension, pii: PiiMode::Tokenize } if dimension == "u"
            ),
            "got: {err}"
        );
    }

    const SCHEMA_PII_HASH_WRONG_TYPE: &str = r#"
version: 1
dimensions:
  - name: u
    source: { kind: context, path: u }
    pii: hash
    cedar: { attribute: user, cedar_type: Long }
"#;

    #[test]
    fn rule9_pii_hash_long_type_errors() {
        let err = AgentSchema::parse(SCHEMA_PII_HASH_WRONG_TYPE).unwrap_err();
        assert!(
            matches!(
                err,
                SchemaError::PiiCedarTypeMismatch {
                    ref dimension,
                    pii: PiiMode::Hash,
                    cedar_type: CedarType::Long
                } if dimension == "u"
            ),
            "got: {err}"
        );
    }

    const SCHEMA_PII_HASH_STRING_TYPE: &str = r#"
version: 1
dimensions:
  - name: u
    source: { kind: context, path: u }
    pii: hash
    cedar: { attribute: user, cedar_type: String }
"#;

    #[test]
    fn rule9_pii_hash_string_type_ok() {
        AgentSchema::parse(SCHEMA_PII_HASH_STRING_TYPE).expect("hash + cedar String is valid");
    }

    // -------- Rule 10: materialized count ------------------------------------

    fn build_materialized_schema(count: usize) -> String {
        let mut yaml = String::from("version: 1\ndimensions:\n");
        for i in 0..count {
            yaml.push_str(&format!(
                "  - name: d{i}\n    source: {{ kind: context, path: d{i} }}\n    clickhouse: {{ column: dim_d{i} }}\n"
            ));
        }
        yaml
    }

    #[test]
    fn rule10_24_materialized_ok() {
        let yaml = build_materialized_schema(24);
        AgentSchema::parse(&yaml).expect("24 materialized dims is the cap");
    }

    #[test]
    fn rule10_25_materialized_errors() {
        let yaml = build_materialized_schema(25);
        let err = AgentSchema::parse(&yaml).unwrap_err();
        assert!(
            matches!(err, SchemaError::TooManyMaterialized(25)),
            "got: {err}"
        );
    }

    #[test]
    fn rule10_30_dims_only_10_materialized_ok() {
        let mut yaml = String::from("version: 1\ndimensions:\n");
        for i in 0..30 {
            yaml.push_str(&format!(
                "  - name: d{i}\n    source: {{ kind: context, path: d{i} }}\n"
            ));
            if i < 10 {
                yaml.push_str(&format!("    clickhouse: {{ column: dim_d{i} }}\n"));
            }
        }
        AgentSchema::parse(&yaml).expect("30 dims with only 10 materialised is valid");
    }

    // -------- Field aliases --------------------------------------------------

    const SCHEMA_ARCH_SPEC_FIELD_NAMES: &str = r#"
version: 1
dimensions:
  - name: bot
    source: { kind: context, path: bot }
    cedar: { attribute: bot, type: String, enum: [a, b] }
"#;

    const SCHEMA_CANONICAL_FIELD_NAMES: &str = r#"
version: 1
dimensions:
  - name: bot
    source: { kind: context, path: bot }
    cedar: { attribute: bot, cedar_type: String, enum_values: [a, b] }
"#;

    #[test]
    fn field_aliases_parse_identically() {
        let a = AgentSchema::parse(SCHEMA_ARCH_SPEC_FIELD_NAMES).unwrap();
        let b = AgentSchema::parse(SCHEMA_CANONICAL_FIELD_NAMES).unwrap();
        assert_eq!(a, b);
    }

    // Focused alias tests: the arch-spec YAML uses `enum:` on derived sources
    // and `type:` on cedar bindings; the canonical field names emitted by our
    // serde derives are `enum_values` and `cedar_type`. Both must parse
    // equivalently. The `field_aliases_parse_identically` test above covers
    // both aliases together via CedarBinding; the two tests below pin each
    // alias in isolation so a regression in either is bisectable.

    #[test]
    fn source_derived_enum_alias_parses() {
        let yaml = r#"
version: 1
dimensions:
  - name: a
    source: { kind: context, path: a }
  - name: environment
    source:
      kind: derived
      template: '${a}'
      enum: [sandbox, dev, prod]
"#;
        let s = AgentSchema::parse(yaml).expect("`enum:` alias on derived source must parse");
        match &s.dimensions[1].source {
            Source::Derived {
                enum_values: Some(values),
                ..
            } => assert_eq!(
                values,
                &vec!["sandbox".to_string(), "dev".to_string(), "prod".to_string()]
            ),
            other => panic!("expected Source::Derived with enum_values, got {other:?}"),
        }
    }

    #[test]
    fn cedar_binding_type_alias_parses() {
        let yaml = r#"
version: 1
dimensions:
  - name: a
    source: { kind: context, path: a }
    cedar: { attribute: a, type: Long }
"#;
        let s = AgentSchema::parse(yaml).expect("`type:` alias on cedar binding must parse");
        let cedar = s.dimensions[0]
            .cedar
            .as_ref()
            .expect("cedar binding present");
        assert_eq!(cedar.cedar_type, CedarType::Long);
    }

    // -------- PiiMode boolean tolerance --------------------------------------

    #[test]
    fn pii_false_parses_to_none() {
        let yaml = r#"
version: 1
dimensions:
  - name: x
    source: { kind: context, path: x }
    pii: false
"#;
        let s = AgentSchema::parse(yaml).unwrap();
        assert_eq!(s.dimensions[0].pii, PiiMode::None);
    }

    #[test]
    fn pii_true_errors() {
        let yaml = r#"
version: 1
dimensions:
  - name: x
    source: { kind: context, path: x }
    pii: true
"#;
        let err = AgentSchema::parse(yaml).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("spell hash/tokenize/drop"), "got: {msg}");
    }

    #[test]
    fn pii_none_string_still_parses() {
        let yaml = r#"
version: 1
dimensions:
  - name: x
    source: { kind: context, path: x }
    pii: none
"#;
        let s = AgentSchema::parse(yaml).unwrap();
        assert_eq!(s.dimensions[0].pii, PiiMode::None);
    }

    // -------- parse_value ----------------------------------------------------

    #[test]
    fn parse_value_accepts_json_value() {
        let v = serde_json::json!({
            "version": 1,
            "dimensions": [
                {
                    "name": "bot_id",
                    "source": { "kind": "context", "path": "bot_id" }
                }
            ]
        });
        let s = AgentSchema::parse_value(v).expect("json value must parse");
        assert_eq!(s.version, 1);
        assert_eq!(s.dimensions.len(), 1);
        assert_eq!(s.dimensions[0].name, "bot_id");
    }

    #[test]
    fn parse_value_shape_error_surfaces_as_validation() {
        // Missing required `version` field — top-level path.
        let v = serde_json::json!({ "dimensions": [] });
        let err = AgentSchema::parse_value(v).unwrap_err();
        assert!(
            matches!(err, SchemaError::Validation(ref m) if m.starts_with("json at `")),
            "got: {err}"
        );
    }

    #[test]
    fn parse_value_nested_shape_error_includes_field_path() {
        // `dimensions[0].source` is missing its required `path` field for a
        // `context` source. `serde_path_to_error` should surface the path to
        // the offending node so operators can locate it in a nested manifest.
        let v = serde_json::json!({
            "version": 1,
            "dimensions": [
                {
                    "name": "bot_id",
                    "source": { "kind": "context" }
                }
            ]
        });
        let err = AgentSchema::parse_value(v).unwrap_err();
        let msg = err.to_string();
        // The path must reference the nested `dimensions[0].source` (or
        // `dimensions.0.source`, depending on serde_path_to_error's exact
        // formatting). Either separator is acceptable; the test asserts the
        // path contains both segments.
        assert!(msg.contains("dimensions"), "missing `dimensions` in: {msg}");
        assert!(msg.contains("source"), "missing `source` in: {msg}");
    }

    // -------- diff_against ---------------------------------------------------

    #[test]
    fn diff_against_none_lists_every_dim_as_added() {
        let s = AgentSchema::parse(SCHEMA_ONE_SCOPING_MATCHED).unwrap();
        let diff = s.diff_against(None);
        assert_eq!(diff.added_dimensions, vec!["account_id".to_string()]);
        assert!(diff.removed_dimensions.is_empty());
        assert!(diff.modified_dimensions.is_empty());
        assert_eq!(
            diff.scoping_changed,
            Some((None, Some("account_id".to_string())))
        );
    }

    #[test]
    fn diff_against_equal_schemas_is_empty() {
        let a = AgentSchema::parse(SCHEMA_ONE_SCOPING_MATCHED).unwrap();
        let b = AgentSchema::parse(SCHEMA_ONE_SCOPING_MATCHED).unwrap();
        let diff = a.diff_against(Some(&b));
        assert!(diff.added_dimensions.is_empty());
        assert!(diff.removed_dimensions.is_empty());
        assert!(diff.modified_dimensions.is_empty());
        assert!(diff.scoping_changed.is_none());
    }

    #[test]
    fn diff_against_detects_added_removed_and_scoping_change() {
        let prev_yaml = r#"
version: 1
scoping_dimension: account_id
dimensions:
  - name: account_id
    source: { kind: context, path: account_id }
    scoping: true
  - name: keep_me
    source: { kind: context, path: k }
  - name: drop_me
    source: { kind: context, path: d }
"#;
        let new_yaml = r#"
version: 2
scoping_dimension: tenant_id
dimensions:
  - name: tenant_id
    source: { kind: context, path: tenant_id }
    scoping: true
  - name: keep_me
    source: { kind: context, path: k_changed }
"#;
        let prev = AgentSchema::parse(prev_yaml).unwrap();
        let new_s = AgentSchema::parse(new_yaml).unwrap();
        let diff = new_s.diff_against(Some(&prev));

        assert_eq!(diff.added_dimensions, vec!["tenant_id".to_string()]);
        let mut removed = diff.removed_dimensions.clone();
        removed.sort();
        assert_eq!(
            removed,
            vec!["account_id".to_string(), "drop_me".to_string()]
        );
        assert_eq!(diff.modified_dimensions, vec!["keep_me".to_string()]);
        assert_eq!(
            diff.scoping_changed,
            Some((
                Some("account_id".to_string()),
                Some("tenant_id".to_string())
            ))
        );
    }
}
