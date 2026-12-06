//! Credential placeholder resolution for proxied requests.
//!
//! Scans request headers (`Authorization`, `X-Api-Key`, `X-API-Key`) for
//! `agentum://SECRET/<lease_id>` placeholders and replaces them with
//! real secret values from the vault's in-memory lease cache.

use agentum_core::AgentumError;
use agentum_vault::VaultService;

/// The `agentum://` prefix that marks a header value as a placeholder.
const AGENTUM_MARKER: &str = "agentum://";

/// Scan a set of header (name, value) pairs for `agentum://` placeholders.
///
/// `tenant_id` is the authenticated caller's tenant — the resolver passes it
/// through to `VaultService::resolve_placeholder`, which rejects any lease
/// that belongs to a different tenant (closes CRITICAL-1: cross-tenant
/// credential exfiltration via vault lease). Callers MUST source this from
/// authenticated session state (e.g. `EnforcerDecision::Allow.tenant_id`),
/// never from request data.
///
/// Returns a list of `(header_name, resolved_value)` pairs for headers that
/// contained placeholders and were successfully resolved.
///
/// # Errors
///
/// Returns `Err` if a placeholder was found but could not be resolved
/// (expired lease, unknown `lease_id`, or cross-tenant attempt). This should
/// result in a 401 to the agent.
pub async fn resolve_headers(
    headers: &[(String, String)],
    vault: &VaultService,
    tenant_id: &str,
) -> Result<Vec<(String, String)>, AgentumError> {
    let mut resolved = Vec::new();

    for (name, value) in headers {
        if !value.contains(AGENTUM_MARKER) {
            continue;
        }

        // The header value may be "Bearer agentum://SECRET/<id>" or just "agentum://SECRET/<id>"
        let resolved_value = if let Some(rest) = value.strip_prefix("Bearer ") {
            if rest.starts_with(AGENTUM_MARKER) {
                let secret = vault.resolve_placeholder(rest, tenant_id).await?;
                format!("Bearer {secret}")
            } else {
                continue;
            }
        } else if value.starts_with(AGENTUM_MARKER) {
            vault.resolve_placeholder(value, tenant_id).await?
        } else {
            continue;
        };

        resolved.push((name.clone(), resolved_value));
    }

    Ok(resolved)
}

/// Check if any value in a set of headers contains an `agentum://` placeholder.
///
/// This is a fast pre-check to avoid unnecessary processing on the hot path.
#[inline]
pub fn has_placeholders(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(_, v)| v.contains(AGENTUM_MARKER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_placeholders_detects_marker() {
        let headers = vec![(
            "Authorization".into(),
            "Bearer agentum://SECRET/abc-123".into(),
        )];
        assert!(has_placeholders(&headers));
    }

    #[test]
    fn has_placeholders_returns_false_for_normal_headers() {
        let headers = vec![
            ("Authorization".into(), "Bearer sk-real-key".into()),
            ("Content-Type".into(), "application/json".into()),
        ];
        assert!(!has_placeholders(&headers));
    }

    #[test]
    fn has_placeholders_detects_plain_agentum_uri() {
        let headers = vec![("X-Api-Key".into(), "agentum://SECRET/lease-456".into())];
        assert!(has_placeholders(&headers));
    }

    #[test]
    fn has_placeholders_empty_headers() {
        let headers: Vec<(String, String)> = vec![];
        assert!(!has_placeholders(&headers));
    }

    #[test]
    fn has_placeholders_marker_in_middle_of_value() {
        // "agentum://" appears but not at position expected by resolve_headers.
        // has_placeholders is a broad check — it just looks for the substring.
        let headers = vec![("X-Custom".into(), "prefix-agentum://SECRET/x".into())];
        assert!(has_placeholders(&headers));
    }
}
