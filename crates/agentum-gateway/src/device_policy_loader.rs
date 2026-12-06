//! Shared loader for the gateway-wide `DeviceToolPolicy` so both the
//! standalone `agentum-gateway` binary and the unified `agentum start`
//! path converge on a single DB-backed source of truth.
//!
//! Extracted from `agentum-gateway/src/main.rs` (previously duplicated as a
//! hardcoded `default_allow_all("cli")` in `agentum-cli`, which meant the
//! bundled binary silently ignored operator-configured policies).
//!
//! R23 §8.1: only `force_non_streaming` (and, from R27, `allowed_providers`)
//! of this row still act. The tool lists (`allowed_tools`, `blocked_tools`),
//! `allowed_mcp_servers` and the Gate-3 regex `argument_blocklist` are
//! retired from the decision path: tool calls are Cedar's to decide
//! (`tool_authz`), and `lupid policy migrate-gate3` converts such a row into
//! Cedar rules. A row that still sets them is reported at load.

use std::collections::HashSet;

use agentum_core::models::device_policy::DeviceToolPolicy;

/// Load the gateway-wide default device tool policy from the
/// `device_tool_policies` table (row where `device_id = 'gateway'`,
/// most recently created).
///
/// Falls back to `DeviceToolPolicy::default_allow_all("gateway")` when no
/// row exists or the query fails — the tool-filter code path is still
/// active, just unrestricted until an admin configures a policy. A DB
/// error is logged but does not abort startup; this matches the
/// fail-open posture of every other policy source on boot.
pub async fn load_gateway_tool_policy(pool: &sqlx::AnyPool) -> DeviceToolPolicy {
    let row = sqlx::query(
        "SELECT policy_version, allowed_tools, blocked_tools, allowed_providers, \
         allowed_mcp_servers, argument_blocklist, force_non_streaming \
         FROM device_tool_policies WHERE device_id = 'gateway' \
         ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await;

    match row {
        Ok(Some(r)) => {
            use sqlx::Row;

            let policy_version: String = r.get("policy_version");

            let allowed_tools: HashSet<String> =
                serde_json::from_str(&r.get::<String, _>("allowed_tools")).unwrap_or_else(|_| {
                    let mut s = HashSet::new();
                    s.insert("*".to_string());
                    s
                });

            let blocked_tools: HashSet<String> =
                serde_json::from_str(&r.get::<String, _>("blocked_tools"))
                    .unwrap_or_else(|_| HashSet::new());

            let allowed_providers: HashSet<String> = serde_json::from_str(
                &r.get::<String, _>("allowed_providers"),
            )
            .unwrap_or_else(|_| {
                let mut s = HashSet::new();
                for p in ["openai", "anthropic", "google"] {
                    s.insert(p.to_string());
                }
                s
            });

            let allowed_mcp_servers: Vec<agentum_core::models::device_policy::ApprovedMcpServer> =
                serde_json::from_str(&r.get::<String, _>("allowed_mcp_servers"))
                    .unwrap_or_else(|_| Vec::new());

            let force_non_streaming = r.get::<i64, _>("force_non_streaming") != 0;

            // Decided on the raw columns, not on the parsed lists: a row the
            // typed parse turns into an empty list (bare-string tokens,
            // malformed JSON) still sets the field.
            let retired = retired_fields_in_use(
                &r.get::<String, _>("allowed_tools"),
                &r.get::<String, _>("blocked_tools"),
                &r.get::<String, _>("allowed_mcp_servers"),
                &r.get::<String, _>("argument_blocklist"),
            );
            if !retired.is_empty() {
                tracing::warn!(
                    fields = ?retired,
                    "the gateway device tool policy sets fields R23 retired from \
                     enforcement; they are NOT enforced. Convert them to Cedar with \
                     `lupid policy migrate-gate3 --gateway-tenant <id>`"
                );
            }

            tracing::info!(
                version = %policy_version,
                allowed = allowed_tools.len(),
                blocked = blocked_tools.len(),
                "loaded gateway device tool policy from DB"
            );

            // V.1: `on_no_visibility` is not in the legacy DB schema
            // yet (migration row lands in a follow-up sprint). Default
            // to "warn" so existing tenants don't silently upgrade to
            // block-on-uncovered when this field is absent.
            DeviceToolPolicy {
                device_id: "gateway".to_string(),
                policy_version,
                allowed_tools,
                blocked_tools,
                allowed_mcp_servers,
                allowed_providers,
                force_non_streaming,
                on_no_visibility: "warn".to_string(),
            }
        }
        Ok(None) => {
            tracing::info!("no gateway tool policy in DB — using default allow-all");
            DeviceToolPolicy::default_allow_all("gateway")
        }
        Err(e) => {
            tracing::warn!(error = %e, "failed to load gateway tool policy — using default allow-all");
            DeviceToolPolicy::default_allow_all("gateway")
        }
    }
}

/// The retired fields (R23 §8.1) a gateway row sets to a non-default
/// value, read from the raw column text.
fn retired_fields_in_use(
    allowed_tools: &str,
    blocked_tools: &str,
    allowed_mcp_servers: &str,
    argument_blocklist: &str,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if allowed_tools_is_set(allowed_tools) {
        out.push("allowed_tools");
    }
    if list_is_set(blocked_tools) {
        out.push("blocked_tools");
    }
    if list_is_set(allowed_mcp_servers) {
        out.push("allowed_mcp_servers");
    }
    if list_is_set(argument_blocklist) {
        out.push("argument_blocklist");
    }
    out
}

/// A list column is set unless it is empty, `null` or `[]`. Text that is
/// not JSON is set: the operator wrote something.
fn list_is_set(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() {
        return false;
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Null) => false,
        Ok(serde_json::Value::Array(items)) => !items.is_empty(),
        _ => true,
    }
}

/// `allowed_tools` is set unless it is empty, `null` or `["*"]` (allow all).
fn allowed_tools_is_set(raw: &str) -> bool {
    let raw = raw.trim();
    if raw.is_empty() {
        return false;
    }
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(serde_json::Value::Null) => false,
        Ok(serde_json::Value::Array(items)) => {
            !(items.len() == 1 && items[0].as_str() == Some("*"))
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_row_reports_no_retired_field() {
        let p = DeviceToolPolicy::default_allow_all("gateway");
        assert!(retired_fields_in_use(
            &serde_json::to_string(&p.allowed_tools).expect("json"),
            &serde_json::to_string(&p.blocked_tools).expect("json"),
            &serde_json::to_string(&p.allowed_mcp_servers).expect("json"),
            "[]",
        )
        .is_empty());
        assert!(retired_fields_in_use("", "", "", "").is_empty());
        assert!(retired_fields_in_use("null", "null", "null", "null").is_empty());
    }

    #[test]
    fn non_default_row_reports_each_retired_field() {
        assert_eq!(
            retired_fields_in_use(
                r#"["Read"]"#,
                r#"["bash"]"#,
                r#"[{"name":"gh","url":"https://gh.example"}]"#,
                "[]",
            ),
            vec!["allowed_tools", "blocked_tools", "allowed_mcp_servers"]
        );
    }

    /// A row whose lists do not parse as the typed shapes is still
    /// reported: bare-string blocklist tokens (which R22 reads as `*` +
    /// block) and malformed JSON. Before the raw-column check the typed
    /// parse fell back to an empty list and nothing was reported.
    #[test]
    fn untyped_or_malformed_lists_are_reported() {
        assert_eq!(
            retired_fields_in_use(r#"["*"]"#, "[]", "[]", r#"["rm -rf", "DROP TABLE"]"#),
            vec!["argument_blocklist"]
        );
        assert_eq!(
            retired_fields_in_use(r#"["*"]"#, "{not json", r#"["gh"]"#, "[]"),
            vec!["blocked_tools", "allowed_mcp_servers"]
        );
    }
}
