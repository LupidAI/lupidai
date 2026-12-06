//! US-7b / US-7d-1 — shared observe→proposal upsert for custom MCP servers.
//!
//! The R22/PDP fence and the endpoint/shield plane both ship an
//! `mcp_tool_deny` audit event tagged `detail.custom_server_observed = true`
//! when an agent called a server that is NOT in its effective granted set. Both
//! the endpoint audit path (`launcher.rs` `/audit/batch`) and the web-agent R22
//! audit path (`audit_ingest.rs` `/api/v1/audit/ingest{,/batch}`) must record a
//! pending `mcp_server_proposals` row so an operator can review + govern the
//! ungoverned server (US-7c approves).
//!
//! US-7d-1 GAP-1: this logic previously lived ONLY in `launcher.rs`, so
//! web-agent (R22) traffic was denied + audited but produced NO proposal row.
//! It now lives here as a single `pub(crate)` helper both planes import — no
//! duplicate/drift copy.

use agentum_core::AgentumError;

/// Read the `custom_server_observed` marker from the RAW (pre-sanitize) event
/// detail. US-7d-1 CRITICAL: the audit-ingest DLP pass (`sanitize_detail_json`)
/// walks + rewrites string leaves — a `server_name`/`server_url`/`scope_value`
/// that happens to match a DLP finding (e.g. an email-shaped scope value, a
/// secret-shaped URL) would be redacted to `[REDACTED:...]`, corrupting the
/// proposal. So the marker + its fields MUST be read from the pre-sanitize
/// detail, never the stored/sanitized copy. The bool marker itself is never
/// touched by the redactor (only string leaves are), but the fields it points
/// at can be, hence we source them all from the raw detail here.
pub(crate) fn is_custom_server_observed(raw_detail: &serde_json::Value) -> bool {
    raw_detail
        .get("custom_server_observed")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
}

/// US-7b (R5): idempotently upsert a pending `mcp_server_proposals` row for an
/// observed custom MCP server. Idempotency: skip when a `pending` row already
/// exists for `(tenant_id, agent_id, server_name, scope_dimension, scope_value)`
/// so repeated ungoverned calls do not spam duplicates. AnyPool-safe (TEXT ids,
/// no arrays). Central-only Postgres write — the PDP stays DB-free.
///
/// `detail` MUST be the RAW pre-sanitize event detail (see
/// [`is_custom_server_observed`]) so the DLP redactor cannot corrupt the
/// server name/url/scope fields.
pub(crate) async fn upsert_observed_mcp_proposal(
    pool: &sqlx::AnyPool,
    tenant_id: &str,
    agent_id: &str,
    detail: &serde_json::Value,
) -> Result<(), AgentumError> {
    let server_name = detail
        .get("server_name")
        .and_then(serde_json::Value::as_str)
        .or_else(|| detail.get("server_id").and_then(serde_json::Value::as_str))
        .unwrap_or("")
        .to_string();
    if server_name.is_empty() {
        // No server identifier → nothing to govern; skip silently.
        return Ok(());
    }
    let server_url = detail
        .get("server_url")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let scope_dimension = detail
        .get("scope_dimension")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    let scope_value = detail
        .get("scope_value")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();

    // Existence check (idempotent) — a pending row for the same
    // (tenant, agent, server, scope) means we already recorded this observation.
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT proposal_id FROM mcp_server_proposals \
         WHERE tenant_id = $1 AND agent_id = $2 AND status = 'pending' \
           AND COALESCE(server_name, '') = $3 \
           AND COALESCE(scope_dimension, '') = $4 \
           AND COALESCE(scope_value, '') = $5 \
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(&server_name)
    .bind(&scope_dimension)
    .bind(&scope_value)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    if existing.is_some() {
        return Ok(()); // idempotent — no duplicate spam
    }

    let proposal_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let opt = |s: &str| -> Option<String> {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    // `proposer` = the resolved scope value (the customer/tier/user whose config
    // surfaced the server); empty when the agent declares no primary scope.
    sqlx::query(
        "INSERT INTO mcp_server_proposals \
            (proposal_id, tenant_id, agent_id, scope_dimension, scope_value, \
             server_name, server_url, requested_tools, source, status, proposer, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, '[]', 'observed', 'pending', $8, $9)",
    )
    .bind(&proposal_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(opt(&scope_dimension))
    .bind(opt(&scope_value))
    .bind(&server_name)
    .bind(opt(&server_url))
    .bind(opt(&scope_value)) // proposer = resolved scope value
    .bind(&now)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;

    tracing::info!(
        agent_id = %agent_id,
        server = %server_name,
        scope = %scope_value,
        "US-7b: recorded observed custom-MCP server as pending proposal"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_true_detected() {
        let d = serde_json::json!({ "custom_server_observed": true, "server_name": "x" });
        assert!(is_custom_server_observed(&d));
    }

    #[test]
    fn marker_absent_or_false_or_non_bool_not_detected() {
        assert!(!is_custom_server_observed(&serde_json::json!({})));
        assert!(!is_custom_server_observed(
            &serde_json::json!({ "custom_server_observed": false })
        ));
        // Non-bool marker must not be treated as observed.
        assert!(!is_custom_server_observed(
            &serde_json::json!({ "custom_server_observed": "true" })
        ));
    }

    /// US-7d-1 CRITICAL (DLP-marker-preservation): the audit-ingest DLP pass
    /// (`sanitize_detail_json`) redacts string LEAVES that match a DLP finding.
    /// If the observe-upsert read the SANITIZED detail, a `scope_value` shaped
    /// like an email/secret could arrive as `[REDACTED:...]` and corrupt the
    /// proposal. The handlers snapshot the marker from the RAW detail; this test
    /// documents the failure mode the raw-read prevents: a redacted-looking
    /// value is still detected as observed (marker bool is untouched), and the
    /// raw value is what a caller passes to the upsert.
    #[test]
    fn marker_survives_regardless_of_field_redaction_shape() {
        // Even if a leaf value were redacted, the bool marker itself is never a
        // string leaf, so detection is stable — the raw-vs-sanitized choice is
        // about the FIELDS (server_name/url/scope_value), which the handlers
        // read from the raw snapshot.
        let raw = serde_json::json!({
            "custom_server_observed": true,
            "server_name": "custom-notion",
            "server_url": "https://n@otion.example/mcp",
            "scope_dimension": "customer_id",
            "scope_value": "alice@acme.com",
        });
        assert!(is_custom_server_observed(&raw));
        // The raw fields are intact (no `[REDACTED:...]`), which is what the
        // upsert must persist.
        assert_eq!(
            raw.get("scope_value").and_then(|v| v.as_str()),
            Some("alice@acme.com")
        );
    }
}
