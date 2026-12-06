-- migrations/205_customer_segment_posture.sql
--
-- B3 Slice 2: operator-set per-customer governance posture. The parallel to
-- the proven per-scope capabilities mechanism (`customer_effective_capabilities`,
-- migration 165). `scope_value` is the agent's identity_model.primary_key
-- dimension value (e.g. a customer_id "acme"); `posture` is the wire form
-- parsed by `GovernancePosture::from_str` ('observe' | 'enforce').
--
-- Central pre-resolves this into the EnforcementBundle's
-- `effective_posture_by_scope` map at bundle-assembly time (L01: the PDP stays
-- DB-free and picks the per-scope posture in-process, falling back to the
-- per-agent `governance_posture` when a scope is absent).
CREATE TABLE IF NOT EXISTS customer_segment_posture (
    tenant_id        TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    scope_value      TEXT NOT NULL,
    posture          TEXT NOT NULL,            -- 'observe' | 'enforce' (GovernancePosture::from_str)
    updated_by_email TEXT NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_id, scope_value)
);
