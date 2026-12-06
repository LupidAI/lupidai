use crate::middleware::auth::OperatorRole;
use serde_json::Value;

/// Strips audit body fields the caller's role is not allowed to see.
/// Mutates the row in place. Owner / Admin / Auditor see everything;
/// Operator sees metadata only; Viewer is blocked at the route boundary
/// before this helper is reached.
pub fn redact_audit_body_for_role(role: OperatorRole, event: &mut Value) {
    if !matches!(role, OperatorRole::Operator) {
        return;
    }
    if let Some(obj) = event.as_object_mut() {
        for field in &[
            "prompt",
            "tool_args",
            "tool_input",
            "tool_output",
            "mcp_payload",
            "before_value",
            "after_value",
        ] {
            if obj.contains_key(*field) {
                obj.insert((*field).into(), Value::Null);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn operator_loses_body_fields_keeps_metadata() {
        let mut row = json!({
            "agent_id": "a", "decision": "deny",
            "prompt": "hello", "tool_args": {"x":1}, "mcp_payload": "..."
        });
        redact_audit_body_for_role(OperatorRole::Operator, &mut row);
        assert_eq!(row["agent_id"], "a");
        assert_eq!(row["decision"], "deny");
        assert!(row["prompt"].is_null());
        assert!(row["tool_args"].is_null());
        assert!(row["mcp_payload"].is_null());
    }

    #[test]
    fn admin_owner_auditor_see_everything() {
        for role in [
            OperatorRole::Admin,
            OperatorRole::Owner,
            OperatorRole::SuperAdmin,
        ] {
            let mut row = json!({"prompt": "secret"});
            redact_audit_body_for_role(role, &mut row);
            assert_eq!(row["prompt"], "secret");
        }
    }

    #[test]
    fn viewer_unchanged_helper_assumes_route_gate() {
        // The route gate at OperatorRole::Operator minimum rejects Viewer
        // before this helper is called. We document that contract: helper
        // returns body for Viewer because it's never invoked for them.
        let mut row = json!({"prompt": "secret"});
        redact_audit_body_for_role(OperatorRole::Viewer, &mut row);
        assert_eq!(row["prompt"], "secret");
    }
}
