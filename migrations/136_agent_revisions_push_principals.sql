-- PRE-S2-10b — OIDC subject allowlist per agent.
--
-- Determines which CI/OIDC subjects (GitHub Actions `repo:org/repo:ref:...`,
-- GitLab `project_path:group/project:ref_type:...`, etc.) are authorised
-- to mint a revision push token for a given agent via the OIDC bearer
-- exchange path on `POST /api/v1/auth/revision-push-token`.
--
-- Operator-managed via the `lupid revision push-principals {list,add,revoke}`
-- CLI at MVP-1; a frontend wizard ships in a separate follow-up.
--
-- `oidc_sub_pattern` is a simple wildcard glob: `*` matches any
-- substring. The bare-asterisk pattern is rejected at insert time
-- because it would grant any OIDC subject from the issuer access to
-- the agent (see PRE-S2-10b risk §Glob-pattern footgun).
--
-- A future Layer-A migration may swap `created_by` (operator email) for
-- a pseudonym FK once `actor_pseudonyms` exists.

CREATE TABLE IF NOT EXISTS agent_revisions_push_principals (
    tenant_id UUID NOT NULL,
    agent_id UUID NOT NULL,
    oidc_iss TEXT NOT NULL,
    oidc_sub_pattern TEXT NOT NULL,
    description TEXT,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, agent_id, oidc_iss, oidc_sub_pattern)
);

CREATE INDEX IF NOT EXISTS agent_revisions_push_principals_active_idx
    ON agent_revisions_push_principals (tenant_id, agent_id, oidc_iss)
    WHERE revoked_at IS NULL;
