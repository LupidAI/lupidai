//! `agent_revisions_push_principals` DAO.
//!
//! Reads + writes for the OIDC push-principal allowlist (migration 136).
//! Each row authorises one `(tenant_id, agent_id, oidc_iss, oidc_sub_pattern)`
//! tuple to mint a revision push token via the OIDC bearer exchange path
//! on `POST /api/v1/auth/revision-push-token`.
//!
//! The pattern matcher is intentionally small: a single `*` matches any
//! substring; everything else is literal. Bare-asterisk patterns are
//! rejected at insert time because they would grant any OIDC subject
//! from the issuer write access to the agent.

use chrono::{DateTime, Utc};
use sqlx::any::AnyRow;
use sqlx::Row;
use uuid::Uuid;

use agentum_core::AgentumError;
use agentum_core::DbPool;

/// One row of `agent_revisions_push_principals`.
#[derive(Debug, Clone)]
pub struct PushPrincipal {
    pub tenant_id: Uuid,
    pub agent_id: Uuid,
    pub oidc_iss: String,
    pub oidc_sub_pattern: String,
    pub description: Option<String>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl PushPrincipal {
    /// Decode an `AnyRow` selected with TIMESTAMPTZ columns cast to
    /// `text` (the sqlx `Any` driver does not implement
    /// `Decode<NaiveDateTime>` — every DAO in this crate that needs
    /// timestamps casts to text and re-parses).
    fn from_row(row: AnyRow) -> Result<Self, AgentumError> {
        let tenant_id: String = row.try_get("tenant_id").map_err(AgentumError::Database)?;
        let agent_id: String = row.try_get("agent_id").map_err(AgentumError::Database)?;
        let oidc_iss: String = row.try_get("oidc_iss").map_err(AgentumError::Database)?;
        let oidc_sub_pattern: String = row
            .try_get("oidc_sub_pattern")
            .map_err(AgentumError::Database)?;
        let description: Option<String> =
            row.try_get("description").map_err(AgentumError::Database)?;
        let created_by: String = row.try_get("created_by").map_err(AgentumError::Database)?;
        let created_at_str: String = row.try_get("created_at").map_err(AgentumError::Database)?;
        let revoked_at_str: String = row.try_get("revoked_at").map_err(AgentumError::Database)?;
        Ok(Self {
            tenant_id: Uuid::parse_str(&tenant_id)
                .map_err(|e| AgentumError::Config(format!("push principal tenant_id: {e}")))?,
            agent_id: Uuid::parse_str(&agent_id)
                .map_err(|e| AgentumError::Config(format!("push principal agent_id: {e}")))?,
            oidc_iss,
            oidc_sub_pattern,
            description,
            created_by,
            created_at: parse_dt_required(&created_at_str)?,
            revoked_at: parse_dt_optional(&revoked_at_str)?,
        })
    }
}

fn parse_dt_required(s: &str) -> Result<DateTime<Utc>, AgentumError> {
    parse_dt_str(s).ok_or_else(|| {
        AgentumError::Config(format!("push principal: created_at {s:?} unparseable"))
    })
}

fn parse_dt_optional(s: &str) -> Result<Option<DateTime<Utc>>, AgentumError> {
    if s.is_empty() {
        return Ok(None);
    }
    Ok(Some(parse_dt_str(s).ok_or_else(|| {
        AgentumError::Config(format!("push principal: revoked_at {s:?} unparseable"))
    })?))
}

fn parse_dt_str(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    for fmt in &["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%d %H:%M:%S%#z"] {
        if let Ok(d) = DateTime::parse_from_str(s, fmt) {
            return Some(d.with_timezone(&Utc));
        }
    }
    None
}

/// Outcome of `check_principal_allowed`.
#[derive(Debug)]
pub enum PrincipalCheckError {
    /// No active row matched the (agent_id, oidc_iss, oidc_sub) tuple.
    NotAllowed,
    /// Underlying DB / data error.
    Db(AgentumError),
}

impl From<sqlx::Error> for PrincipalCheckError {
    fn from(e: sqlx::Error) -> Self {
        Self::Db(AgentumError::Database(e))
    }
}

/// Reject empty patterns and patterns consisting solely of asterisks.
/// `repo:*` is fine; `*` or `**` is not.
pub fn validate_sub_pattern(pat: &str) -> Result<(), AgentumError> {
    let trimmed = pat.trim();
    if trimmed.is_empty() {
        return Err(AgentumError::Config(
            "oidc_sub_pattern must not be empty (PRE-S2-10b)".into(),
        ));
    }
    if trimmed.chars().all(|c| c == '*') {
        return Err(AgentumError::Config(format!(
            "oidc_sub_pattern `{trimmed}` is too permissive — at least one literal segment required \
             (PRE-S2-10b risk §Glob-pattern footgun)"
        )));
    }
    Ok(())
}

/// Match a literal `sub` against a glob pattern. `*` matches any
/// (possibly empty) substring; all other characters are literal. This is
/// the minimal matcher needed for GHA / GitLab `sub` shapes and avoids
/// pulling in a glob crate.
pub fn matches_pattern(pattern: &str, sub: &str) -> bool {
    // Split the pattern on `*`; each segment must appear in order in
    // `sub`, with the first segment anchored to the start and the last
    // segment anchored to the end if the pattern does not start/end with
    // `*`.
    let segments: Vec<&str> = pattern.split('*').collect();
    if segments.len() == 1 {
        // No wildcard — exact match.
        return pattern == sub;
    }
    let mut cursor = 0usize;
    let starts_with_star = pattern.starts_with('*');
    let ends_with_star = pattern.ends_with('*');

    for (i, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        if i == 0 && !starts_with_star {
            if !sub[cursor..].starts_with(seg) {
                return false;
            }
            cursor += seg.len();
        } else if i == segments.len() - 1 && !ends_with_star {
            // Must anchor to the end.
            return sub[cursor..].ends_with(seg);
        } else {
            match sub[cursor..].find(seg) {
                Some(pos) => cursor += pos + seg.len(),
                None => return false,
            }
        }
    }
    true
}

/// Check whether `(agent_id, oidc_iss, oidc_sub)` is allowed by any
/// active (non-revoked) push-principal row. Returns `Ok(())` on a hit,
/// `Err(PrincipalCheckError::NotAllowed)` otherwise.
pub async fn check_principal_allowed(
    pool: &DbPool,
    agent_id: Uuid,
    oidc_iss: &str,
    oidc_sub: &str,
) -> Result<(), PrincipalCheckError> {
    // Fetch every active pattern for this (agent_id, oidc_iss) and test
    // each in memory. The active-only index keeps this set small in
    // practice; agents rarely have more than a handful of CI principals.
    let rows = sqlx::query(
        "SELECT oidc_sub_pattern FROM agent_revisions_push_principals \
         WHERE agent_id = $1::uuid AND oidc_iss = $2 AND revoked_at IS NULL",
    )
    .bind(agent_id.to_string())
    .bind(oidc_iss)
    .fetch_all(pool)
    .await?;

    for row in rows {
        let pattern: String = row
            .try_get("oidc_sub_pattern")
            .map_err(|e| PrincipalCheckError::Db(AgentumError::Database(e)))?;
        if matches_pattern(&pattern, oidc_sub) {
            return Ok(());
        }
    }
    Err(PrincipalCheckError::NotAllowed)
}

/// List every push-principal row (active + revoked) for an agent.
pub async fn list_for_agent(
    pool: &DbPool,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> Result<Vec<PushPrincipal>, AgentumError> {
    let rows = sqlx::query(
        "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, \
                oidc_iss, oidc_sub_pattern, description, created_by, \
                created_at::text AS created_at, \
                COALESCE(revoked_at::text, '') AS revoked_at \
         FROM agent_revisions_push_principals \
         WHERE tenant_id = $1::uuid AND agent_id = $2::uuid \
         ORDER BY created_at DESC",
    )
    .bind(tenant_id.to_string())
    .bind(agent_id.to_string())
    .fetch_all(pool)
    .await
    .map_err(AgentumError::Database)?;

    rows.into_iter().map(PushPrincipal::from_row).collect()
}

/// Insert a new push-principal row. Validates `oidc_sub_pattern` first.
/// Returns the inserted row.
pub async fn add(
    pool: &DbPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    oidc_iss: &str,
    oidc_sub_pattern: &str,
    description: Option<&str>,
    created_by: &str,
) -> Result<PushPrincipal, AgentumError> {
    validate_sub_pattern(oidc_sub_pattern)?;

    sqlx::query(
        "INSERT INTO agent_revisions_push_principals \
             (tenant_id, agent_id, oidc_iss, oidc_sub_pattern, description, created_by) \
         VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6) \
         ON CONFLICT (tenant_id, agent_id, oidc_iss, oidc_sub_pattern) \
         DO UPDATE SET revoked_at = NULL, description = EXCLUDED.description, \
                       created_by = EXCLUDED.created_by",
    )
    .bind(tenant_id.to_string())
    .bind(agent_id.to_string())
    .bind(oidc_iss)
    .bind(oidc_sub_pattern)
    .bind(description)
    .bind(created_by)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;

    let row = sqlx::query(
        "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, \
                oidc_iss, oidc_sub_pattern, description, created_by, \
                created_at::text AS created_at, \
                COALESCE(revoked_at::text, '') AS revoked_at \
         FROM agent_revisions_push_principals \
         WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND oidc_iss = $3 \
               AND oidc_sub_pattern = $4",
    )
    .bind(tenant_id.to_string())
    .bind(agent_id.to_string())
    .bind(oidc_iss)
    .bind(oidc_sub_pattern)
    .fetch_one(pool)
    .await
    .map_err(AgentumError::Database)?;

    PushPrincipal::from_row(row)
}

/// Fetch a single push-principal row by composite key (active OR revoked).
/// Returns `Ok(None)` if no row matches. Used by `revoke_handler` to look
/// up the row's `created_by` / `created_at` for the audit trail before
/// soft-deleting.
pub async fn find_by_key(
    pool: &DbPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    oidc_iss: &str,
    oidc_sub_pattern: &str,
) -> Result<Option<PushPrincipal>, AgentumError> {
    let maybe_row = sqlx::query(
        "SELECT tenant_id::text AS tenant_id, agent_id::text AS agent_id, \
                oidc_iss, oidc_sub_pattern, description, created_by, \
                created_at::text AS created_at, \
                COALESCE(revoked_at::text, '') AS revoked_at \
         FROM agent_revisions_push_principals \
         WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND oidc_iss = $3 \
               AND oidc_sub_pattern = $4",
    )
    .bind(tenant_id.to_string())
    .bind(agent_id.to_string())
    .bind(oidc_iss)
    .bind(oidc_sub_pattern)
    .fetch_optional(pool)
    .await
    .map_err(AgentumError::Database)?;

    maybe_row.map(PushPrincipal::from_row).transpose()
}

/// Soft-delete (set `revoked_at = NOW()`). Returns true if a row was
/// updated, false if no matching active row existed.
pub async fn revoke(
    pool: &DbPool,
    tenant_id: Uuid,
    agent_id: Uuid,
    oidc_iss: &str,
    oidc_sub_pattern: &str,
) -> Result<bool, AgentumError> {
    let result = sqlx::query(
        "UPDATE agent_revisions_push_principals \
         SET revoked_at = NOW() \
         WHERE tenant_id = $1::uuid AND agent_id = $2::uuid AND oidc_iss = $3 \
               AND oidc_sub_pattern = $4 AND revoked_at IS NULL",
    )
    .bind(tenant_id.to_string())
    .bind(agent_id.to_string())
    .bind(oidc_iss)
    .bind(oidc_sub_pattern)
    .execute(pool)
    .await
    .map_err(AgentumError::Database)?;
    Ok(result.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_empty_rejected() {
        assert!(validate_sub_pattern("").is_err());
        assert!(validate_sub_pattern("   ").is_err());
    }

    #[test]
    fn pattern_bare_asterisks_rejected() {
        assert!(validate_sub_pattern("*").is_err());
        assert!(validate_sub_pattern("**").is_err());
        assert!(validate_sub_pattern("***").is_err());
    }

    #[test]
    fn pattern_with_literal_segment_accepted() {
        assert!(validate_sub_pattern("repo:foo/bar:ref:*").is_ok());
        assert!(validate_sub_pattern("repo:foo/bar:ref:refs/heads/main").is_ok());
        assert!(validate_sub_pattern("*:ref:refs/heads/main").is_ok());
    }

    #[test]
    fn match_exact_no_wildcard() {
        assert!(matches_pattern(
            "repo:org/r:ref:refs/heads/main",
            "repo:org/r:ref:refs/heads/main"
        ));
        assert!(!matches_pattern(
            "repo:org/r:ref:refs/heads/main",
            "repo:org/r:ref:refs/heads/dev"
        ));
    }

    #[test]
    fn match_trailing_wildcard() {
        assert!(matches_pattern(
            "repo:org/r:*",
            "repo:org/r:ref:refs/heads/main"
        ));
        assert!(matches_pattern("repo:org/r:*", "repo:org/r:"));
        assert!(!matches_pattern(
            "repo:org/r:*",
            "repo:other/r:ref:refs/heads/main"
        ));
    }

    #[test]
    fn match_leading_wildcard() {
        assert!(matches_pattern(
            "*:ref:refs/heads/main",
            "repo:org/r:ref:refs/heads/main"
        ));
        assert!(!matches_pattern(
            "*:ref:refs/heads/main",
            "repo:org/r:ref:refs/heads/dev"
        ));
    }

    #[test]
    fn match_middle_wildcard() {
        assert!(matches_pattern(
            "repo:org/*:ref:refs/heads/main",
            "repo:org/anything:ref:refs/heads/main"
        ));
        assert!(!matches_pattern(
            "repo:org/*:ref:refs/heads/main",
            "repo:org/anything:ref:refs/heads/dev"
        ));
    }
}
