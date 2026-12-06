use crate::schema::{CedarType, PiiMode};

#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    #[error("yaml parse: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("validation: {0}")]
    Validation(String),
    #[error("scoping dimension '{0}' not found in dimensions list")]
    UnknownScopingDimension(String),
    #[error("multiple scoping dimensions (max 1)")]
    MultipleScopingDimensions,
    #[error("invalid dimension name '{0}': must match [a-z][a-z0-9_]{{0,31}}")]
    InvalidDimensionName(String),
    #[error("duplicate cedar attribute '{0}'")]
    DuplicateCedarAttribute(String),
    #[error("derived template references undeclared dimension '{0}'")]
    DerivedReferenceMissing(String),
    #[error("enrichment_ref '{0}' has no matching enrichment block")]
    UnknownEnrichmentRef(String),
    #[error(
        "too many materialized dimensions ({0} > 24); mark some clickhouse.materialized: false"
    )]
    TooManyMaterialized(usize),
    #[error("duplicate clickhouse column '{0}'")]
    DuplicateClickhouseColumn(String),
    #[error("clickhouse column '{0}' must start with 'dim_'")]
    InvalidClickhouseColumnPrefix(String),
    #[error(
        "dimension '{dimension}' has pii={pii:?} but no cedar.attribute; pii-hashed/tokenized dimensions must declare a cedar binding to be policy-readable"
    )]
    PiiRequiresCedarAttribute { dimension: String, pii: PiiMode },
    #[error(
        "dimension '{dimension}' has pii={pii:?} but cedar.cedar_type={cedar_type:?}; hashed/tokenized values must bind to cedar_type=String"
    )]
    PiiCedarTypeMismatch {
        dimension: String,
        pii: PiiMode,
        cedar_type: CedarType,
    },
    #[error("derived template parse error: {0}")]
    DerivedTemplate(String),
    #[error("multiple identity_key dimensions (max 1)")]
    MultipleIdentityKeyDimensions,
    #[error("multiple display dimensions (max 1)")]
    MultipleDisplayDimensions,
    #[error(
        "display dimension '{0}' has pii=hash|drop; a display name must be pii=none or tokenize to remain human-readable"
    )]
    DisplayDimensionNotReadable(String),
}

impl SchemaError {
    /// Stable, machine-readable code for each variant.
    ///
    /// Mirrors `ValidationIssueCode` in `sdk/typescript/src/manifest/errors.ts`.
    /// Used by the cross-validator parity gate to compare Rust and TS
    /// validator outputs by name without relying on the `Debug` form.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Yaml(_) => "Yaml",
            Self::Validation(_) => "Validation",
            Self::UnknownScopingDimension(_) => "UnknownScopingDimension",
            Self::MultipleScopingDimensions => "MultipleScopingDimensions",
            Self::InvalidDimensionName(_) => "InvalidDimensionName",
            Self::DuplicateCedarAttribute(_) => "DuplicateCedarAttribute",
            Self::DerivedReferenceMissing(_) => "DerivedReferenceMissing",
            Self::UnknownEnrichmentRef(_) => "UnknownEnrichmentRef",
            Self::TooManyMaterialized(_) => "TooManyMaterialized",
            Self::DuplicateClickhouseColumn(_) => "DuplicateClickhouseColumn",
            Self::InvalidClickhouseColumnPrefix(_) => "InvalidClickhouseColumnPrefix",
            Self::PiiRequiresCedarAttribute { .. } => "PiiRequiresCedarAttribute",
            Self::PiiCedarTypeMismatch { .. } => "PiiCedarTypeMismatch",
            Self::DerivedTemplate(_) => "DerivedTemplate",
            Self::MultipleIdentityKeyDimensions => "MultipleIdentityKeyDimensions",
            Self::MultipleDisplayDimensions => "MultipleDisplayDimensions",
            Self::DisplayDimensionNotReadable(_) => "DisplayDimensionNotReadable",
        }
    }
}
