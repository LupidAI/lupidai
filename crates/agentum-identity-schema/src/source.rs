use serde::{Deserialize, Serialize};

use crate::schema::WhenMissing;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    Context {
        path: String,
    },
    RequestHeader {
        header: String,
        #[serde(default)]
        when_missing: WhenMissing,
    },
    Derived {
        template: String,
        #[serde(default, alias = "enum")]
        enum_values: Option<Vec<String>>,
    },
    Enrichment {
        enrichment_ref: String,
    },
}
