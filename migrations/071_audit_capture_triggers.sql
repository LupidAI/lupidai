-- Migration 071: Conditional chain-of-thought capture triggers (Sprint 2.8.3.1).
--
-- Adds the `audit_capture_triggers` table. Chain-of-thought (reasoning step)
-- capture is OFF by default — it generates 10–50× normal event sizes and
-- carries heightened PII risk (model IP, raw prompts, tool results).
--
-- Operators explicitly enable capture via:
--   POST /api/v1/audit/capture  → create_capture_trigger (Admin)
--   GET  /api/v1/audit/capture  → list_capture_triggers  (Viewer)
--   DELETE /api/v1/audit/capture/:trigger_id → delete_capture_trigger (Admin)
--
-- SDKs poll `GET /audit/capture?scope=session:<uuid>` every 30 seconds.
-- When an active trigger exists for the scope, framework wrappers
-- (LangChain BaseCallbackHandler, CrewAI step_callback, AutoGen
-- register_reply) emit `AgentReasoningStep` events.
--
-- Scope patterns (enforced by the route handler and the CHECK constraint):
--   'tenant'            — all sessions in the tenant
--   'session:<uuid>'    — single session (len = 8 + 36 = 44 chars)
--   'agent:<uuid>'      — all sessions for a specific agent (len = 6 + 36 = 42)
--
-- Triggers soft-delete (released_at) rather than hard-delete so the audit
-- trail can show which trigger authorized a given reasoning capture.
--
-- Migration 072 adds the Postgres trigger that validates `AgentReasoningStep`
-- events against this table at INSERT time.

CREATE TABLE IF NOT EXISTS audit_capture_triggers (
    trigger_id           TEXT        PRIMARY KEY,
    tenant_id            TEXT        NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- Scope: 'tenant' | 'session:<uuid>' | 'agent:<uuid>'
    scope                TEXT        NOT NULL,
    -- Whether this trigger is currently active (set to false when released).
    active               BOOLEAN     NOT NULL DEFAULT TRUE,
    -- Optional minimum risk_score threshold. If set, the SDK only captures
    -- when the triggering event's risk_score >= this value.
    risk_score_threshold REAL,
    -- When capture authorization expires (max 7 days from creation).
    expires_at           TIMESTAMPTZ NOT NULL,
    -- Operator who opened the trigger.
    opened_by            TEXT        NOT NULL,
    -- Human-readable reason (e.g. "investigating incident INC-2024-042").
    reason               TEXT        NOT NULL,
    -- When the trigger was created.
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- When the trigger was released (NULL = still active).
    released_at          TIMESTAMPTZ,

    -- Scope validation: must be 'tenant', 'session:<36-char-uuid>', or
    -- 'agent:<36-char-uuid>'.
    CONSTRAINT chk_capture_trigger_scope CHECK (
        scope = 'tenant'
        OR (scope LIKE 'session:%' AND length(scope) = 44)
        OR (scope LIKE 'agent:%'   AND length(scope) = 42)
    )
);

-- Primary lookup: is there an active trigger for this (tenant, scope)?
CREATE INDEX IF NOT EXISTS idx_audit_capture_triggers_active
    ON audit_capture_triggers (tenant_id, scope)
    WHERE released_at IS NULL AND active = TRUE;

-- Administrative list: all triggers for a tenant ordered by creation time.
CREATE INDEX IF NOT EXISTS idx_audit_capture_triggers_tenant_created
    ON audit_capture_triggers (tenant_id, created_at DESC);
