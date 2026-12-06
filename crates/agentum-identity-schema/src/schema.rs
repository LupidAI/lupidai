use std::collections::BTreeMap;
use std::fmt;

use serde::{
    de::{self, Visitor},
    Deserialize, Deserializer, Serialize,
};

use crate::source::Source;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentSchema {
    pub version: i32,
    #[serde(default)]
    pub scoping_dimension: Option<String>,
    pub dimensions: Vec<Dimension>,
    #[serde(default)]
    pub enrichments: BTreeMap<String, EnrichmentDef>,
    /// Custom Cedar entity types declared by the manifest (e.g., `Subagent`, `Channel`).
    /// The identity schema stores opaque JSON for round-trip preservation; the
    /// authoritative typed parser lives in `crates/agentum-manifest` (not yet shipped at HEAD).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entity_types: Vec<serde_json::Value>,
    /// External ACL provenance providers (e.g., Salesforce, SharePoint, OIDC groups).
    /// Declared via `binding_mode: acl_edge`; the identity schema stores opaque JSON for
    /// round-trip preservation. The authoritative typed parser lives in
    /// `crates/agentum-manifest` (not yet shipped at HEAD).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_sources: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Dimension {
    pub name: String,
    pub source: Source,
    #[serde(default)]
    pub scoping: bool,
    /// US-2 (R4a): designates the ONE dimension whose resolved value
    /// canonically identifies the individual user (feeds R4 canonicalization).
    /// Behavior-neutral at this slice — declared + projected into the bundle,
    /// NOT yet consumed by ingest/resolver.
    #[serde(default)]
    pub identity_key: bool,
    /// US-2 (R1a): designates the ONE dimension that is the human-readable
    /// display name (feeds R1). Behavior-neutral at this slice — declared +
    /// projected into the bundle, NOT yet consumed by ingest/resolver.
    #[serde(default)]
    pub display: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub cedar: Option<CedarBinding>,
    #[serde(default)]
    pub clickhouse: Option<ClickhouseHint>,
    #[serde(default)]
    pub pii: PiiMode,
    #[serde(default)]
    pub when_missing: WhenMissing,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PiiMode {
    #[default]
    None,
    Hash,
    Tokenize,
    Drop,
}

impl<'de> Deserialize<'de> for PiiMode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = PiiMode;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a pii mode: false | \"none\" | \"hash\" | \"tokenize\" | \"drop\"")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> Result<PiiMode, E> {
                if v {
                    Err(E::custom(
                        "pii: true is not a valid mode; spell hash/tokenize/drop explicitly",
                    ))
                } else {
                    Ok(PiiMode::None)
                }
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<PiiMode, E> {
                match v {
                    "none" => Ok(PiiMode::None),
                    "hash" => Ok(PiiMode::Hash),
                    "tokenize" => Ok(PiiMode::Tokenize),
                    "drop" => Ok(PiiMode::Drop),
                    other => Err(E::custom(format!("unknown pii mode: {other}"))),
                }
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<PiiMode, E> {
                self.visit_str(&v)
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WhenMissing {
    #[default]
    Reject,
    Null,
    Default,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CedarBinding {
    pub attribute: String,
    #[serde(default, alias = "type")]
    pub cedar_type: CedarType,
    #[serde(default, alias = "enum")]
    pub enum_values: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "PascalCase")]
pub enum CedarType {
    #[default]
    String,
    Long,
    Boolean,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClickhouseHint {
    pub column: String,
    #[serde(default = "default_codec")]
    pub codec: String,
    #[serde(default = "default_true")]
    pub materialized: bool,
}

fn default_codec() -> String {
    "LowCardinality(String)".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EnrichmentDef {
    pub kind: String,
    pub url: String,
    pub timeout_ms: u32,
    pub on_failure: FailureMode,
    #[serde(default)]
    pub include_dimensions: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    FailOpen,
    FailClosed,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SchemaError;

    // Canonical 5-dimension fixture. The arch-spec YAML
    // mixes a few field shapes (e.g. `pii: false`, `type: String`,
    // `enum: [...]`, full enrichment blocks with auth/cache) that the
    // validator will normalise. Here we exercise the typed surface, so the
    // fixture uses the field names emitted by the `serde` derives here
    // (`cedar_type`, `enum_values`, `PiiMode` enum, slim `EnrichmentDef`).
    // Same five dimensions, same intent.
    const FIXTURE_V1: &str = r#"
version: 3
scoping_dimension: account_id
dimensions:
  - name: account_id
    source:
      kind: request_header
      header: x-vendor-account-id
      when_missing: reject
    scoping: true
    required: true
    cedar:
      attribute: account
      cedar_type: String
    clickhouse:
      column: dim_account_id
      codec: LowCardinality(String)
      materialized: true
    pii: none
    when_missing: reject
  - name: bot_id
    source:
      kind: context
      path: bot_id
    scoping: false
    required: true
    cedar:
      attribute: bot
      cedar_type: String
    clickhouse:
      column: dim_bot_id
      codec: String
      materialized: true
    pii: none
    when_missing: reject
  - name: environment
    source:
      kind: derived
      template: '${bot_id | regex_extract "_(sandbox|dev|prod)$" | default "prod"}'
      enum_values: [sandbox, dev, prod]
    scoping: false
    required: true
    cedar:
      attribute: environment
      cedar_type: String
    clickhouse:
      column: dim_environment
      codec: LowCardinality(String)
      materialized: true
    pii: none
    when_missing: reject
  - name: end_user_id
    source:
      kind: context
      path: user_id
    scoping: false
    required: false
    cedar:
      attribute: user
      cedar_type: String
    clickhouse:
      column: dim_user_id_h
      codec: String
      materialized: true
    pii: hash
    when_missing: reject
  - name: user_class
    source:
      kind: enrichment
      enrichment_ref: classify_user
    scoping: false
    required: false
    cedar:
      attribute: user_class
      cedar_type: String
      enum_values: [paying, trial, demo, anonymous]
    clickhouse:
      column: dim_user_class
      codec: LowCardinality(String)
      materialized: true
    pii: none
    when_missing: reject
enrichments:
  classify_user:
    kind: webhook
    url: https://identity.internal.example.com/api/classify_user
    timeout_ms: 250
    on_failure: fail_open
    include_dimensions: [account_id, end_user_id]
"#;

    #[test]
    fn yaml_round_trip_preserves_structure() {
        let parsed: AgentSchema =
            serde_yaml::from_str(FIXTURE_V1).expect("fixture must parse as AgentSchema");
        let reserialised =
            serde_yaml::to_string(&parsed).expect("typed schema must serialise to YAML");
        let reparsed: AgentSchema =
            serde_yaml::from_str(&reserialised).expect("round-tripped YAML must reparse");
        assert_eq!(parsed, reparsed);

        // Structural sanity checks on the parsed shape.
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.scoping_dimension.as_deref(), Some("account_id"));
        assert_eq!(parsed.dimensions.len(), 5);
        assert!(parsed.enrichments.contains_key("classify_user"));
    }

    #[test]
    fn spec2_extensions_round_trip_as_opaque_values() {
        // The entity_types/acl_sources blocks are preserved
        // as opaque serde_json::Value through AgentSchema. The authoritative
        // typed parser lives in crates/agentum-manifest; AgentSchema only
        // guarantees lossless round-trip.
        let yaml = r#"
version: 3
scoping_dimension: account_id
dimensions:
  - name: account_id
    source:
      kind: request_header
      header: x-vendor-account-id
      when_missing: reject
    scoping: true
    required: true
    pii: none
    when_missing: reject
entity_types:
  - kind: Subagent
    ids: [retrieval, output, classify, confirm]
  - kind: Channel
    ids: [chat, voice, sms, whatsapp, email, embed_widget]
acl_sources:
  - id: salesforce
    type: oauth
    scope: org
    enrichment_url: https://identity.internal.example.com/api/acl
    cache_ttl: 5m
    audit_required: true
"#;
        let parsed: AgentSchema =
            serde_yaml::from_str(yaml).expect("Spec 2 extensions parse via serde_yaml");
        assert_eq!(
            parsed.entity_types.len(),
            2,
            "both entity_type entries preserved"
        );
        assert_eq!(parsed.acl_sources.len(), 1, "acl_source entry preserved");

        // Round-trip via YAML — opaque values survive the typed-struct boundary.
        let reserialised = serde_yaml::to_string(&parsed).expect("serialise back to YAML");
        let reparsed: AgentSchema = serde_yaml::from_str(&reserialised).expect("re-parse");
        assert_eq!(parsed, reparsed);

        // The typed shape lives in agentum-manifest (not yet shipped at HEAD).
        // When that crate lands, its typed parser deserialises from these opaque
        // Values without intermediate transformation.
    }

    #[test]
    fn pii_mode_serialises_snake_case() {
        assert_eq!(serde_json::to_string(&PiiMode::None).unwrap(), "\"none\"");
        assert_eq!(serde_json::to_string(&PiiMode::Hash).unwrap(), "\"hash\"");
        assert_eq!(
            serde_json::to_string(&PiiMode::Tokenize).unwrap(),
            "\"tokenize\""
        );
        assert_eq!(serde_json::to_string(&PiiMode::Drop).unwrap(), "\"drop\"");
    }

    #[test]
    fn when_missing_serialises_snake_case() {
        assert_eq!(
            serde_json::to_string(&WhenMissing::Reject).unwrap(),
            "\"reject\""
        );
        assert_eq!(
            serde_json::to_string(&WhenMissing::Null).unwrap(),
            "\"null\""
        );
        assert_eq!(
            serde_json::to_string(&WhenMissing::Default).unwrap(),
            "\"default\""
        );
    }

    #[test]
    fn source_request_header_tag_is_snake_case() {
        let src = Source::RequestHeader {
            header: "x-vendor-account-id".to_string(),
            when_missing: WhenMissing::Reject,
        };
        let json = serde_json::to_string(&src).unwrap();
        // Tagged enum: `{"kind":"request_header","header":"...","when_missing":"reject"}`.
        assert!(json.contains("\"kind\":\"request_header\""), "got: {json}");
    }

    #[test]
    fn failure_mode_serialises_snake_case() {
        assert_eq!(
            serde_json::to_string(&FailureMode::FailOpen).unwrap(),
            "\"fail_open\""
        );
        assert_eq!(
            serde_json::to_string(&FailureMode::FailClosed).unwrap(),
            "\"fail_closed\""
        );
    }

    #[test]
    fn cedar_type_serialises_pascal_case() {
        assert_eq!(
            serde_json::to_string(&CedarType::String).unwrap(),
            "\"String\""
        );
        assert_eq!(serde_json::to_string(&CedarType::Long).unwrap(), "\"Long\"");
        assert_eq!(
            serde_json::to_string(&CedarType::Boolean).unwrap(),
            "\"Boolean\""
        );
    }

    #[test]
    fn schema_error_display_templates_match() {
        let yaml_err: serde_yaml::Error =
            serde_yaml::from_str::<AgentSchema>("not: valid: yaml: at: all:").unwrap_err();
        let yaml_msg = SchemaError::Yaml(yaml_err).to_string();
        assert!(yaml_msg.starts_with("yaml parse: "), "got: {yaml_msg}");

        assert_eq!(
            SchemaError::Validation("bad shape".to_string()).to_string(),
            "validation: bad shape"
        );
        assert_eq!(
            SchemaError::UnknownScopingDimension("account_id".to_string()).to_string(),
            "scoping dimension 'account_id' not found in dimensions list"
        );
        assert_eq!(
            SchemaError::MultipleScopingDimensions.to_string(),
            "multiple scoping dimensions (max 1)"
        );
        assert_eq!(
            SchemaError::InvalidDimensionName("Bad-Name".to_string()).to_string(),
            "invalid dimension name 'Bad-Name': must match [a-z][a-z0-9_]{0,31}"
        );
        assert_eq!(
            SchemaError::DuplicateCedarAttribute("account".to_string()).to_string(),
            "duplicate cedar attribute 'account'"
        );
        assert_eq!(
            SchemaError::DerivedReferenceMissing("bot_id".to_string()).to_string(),
            "derived template references undeclared dimension 'bot_id'"
        );
        assert_eq!(
            SchemaError::UnknownEnrichmentRef("classify_user".to_string()).to_string(),
            "enrichment_ref 'classify_user' has no matching enrichment block"
        );
        assert_eq!(
            SchemaError::TooManyMaterialized(25).to_string(),
            "too many materialized dimensions (25 > 24); mark some clickhouse.materialized: false"
        );
    }
}
