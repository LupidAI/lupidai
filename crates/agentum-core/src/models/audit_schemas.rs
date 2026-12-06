/// JSON Schema validator for canonical audit detail schemas.
///
/// Validates the `detail` payload on incoming audit events against the
/// compliance-critical event-type schemas (LlmCall, PolicyDeny,
/// ApprovalGranted, etc.).  Soft-fails for legacy SDKs (schema_version
/// absent or "0"); hard-fails for v1.0+ violations.
use std::collections::HashMap;

/// A compiled schema entry for one event type.
#[derive(Debug, Clone)]
pub struct AuditSchema {
    /// The event_type string this schema covers.
    pub event_type: String,
    /// Required top-level keys in the `detail` JSON object.
    pub required_fields: Vec<String>,
}

/// Registry of all known audit-detail schemas, keyed by event_type.
#[derive(Debug, Default)]
pub struct SchemaRegistry {
    schemas: HashMap<String, AuditSchema>,
}

impl SchemaRegistry {
    /// Build the registry with the compliance-critical schemas.
    pub fn new() -> Self {
        let mut schemas = HashMap::new();

        let entries: &[(&str, &[&str])] = &[
            ("llm_call", &["model", "input_tokens"]),
            ("policy_deny", &["action", "resource"]),
            ("policy_allow", &["action", "resource"]),
            // approval events use request_id/decided_by (matches HITL API + frontend renderers)
            ("approval_granted", &["request_id", "decided_by"]),
            ("approval_denied", &["request_id", "decided_by", "reason"]),
            ("auth_failed", &["principal", "reason"]),
            ("session_started", &["session_id", "principal"]),
            ("session_ended", &["session_id", "principal"]),
            ("tool_call", &["tool"]),
        ];

        for (event_type, fields) in entries {
            schemas.insert(
                event_type.to_string(),
                AuditSchema {
                    event_type: event_type.to_string(),
                    required_fields: fields.iter().map(|s| s.to_string()).collect(),
                },
            );
        }

        Self { schemas }
    }

    /// Validate a `detail` JSON value for the given event_type.
    ///
    /// Returns `Ok(())` if:
    /// - no schema is registered for this event_type (unknown type, pass-through), or
    /// - all required fields are present.
    ///
    /// Returns `Err(missing_fields)` if any required fields are absent.
    pub fn validate(
        &self,
        event_type: &str,
        detail: &serde_json::Value,
    ) -> Result<(), Vec<String>> {
        let Some(schema) = self.schemas.get(event_type) else {
            return Ok(());
        };

        let obj = match detail.as_object() {
            Some(o) => o,
            None => return Err(schema.required_fields.clone()),
        };

        let missing: Vec<String> = schema
            .required_fields
            .iter()
            .filter(|f| !obj.contains_key(f.as_str()))
            .cloned()
            .collect();

        if missing.is_empty() {
            Ok(())
        } else {
            Err(missing)
        }
    }

    /// Returns all registered event types.
    pub fn event_types(&self) -> Vec<&str> {
        self.schemas.keys().map(|s| s.as_str()).collect()
    }
}
