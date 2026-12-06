-- R98 (D-4) — typed engine identity on `agents`.
--
-- Every pre-R98 endpoint shield daemon enrolled via /launcher/enroll with the
-- name `agentum-shield` and (without a project-scoped key) got ONE tenant-wide
-- `framework = 'launcher'` agent with no exec identity and no project, which
-- then leaked into GET /agents, device views and the max_agents quota.
--
-- New enrols attach the engine to the device's own `device:<host>` agent
-- (crates/agentum-api/src/engine_identity.rs). This column types the legacy
-- rows so every listing / quota filters them out (`identity_kind <> 'engine'`)
-- without name matching.
--
-- Reconciliation is a kind change only: the rows stay ACTIVE (deployed daemons
-- still hold cached credentials for them and heartbeat through them); no row,
-- session or audit history is deleted. Forward-only; no down.
ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS identity_kind TEXT NOT NULL DEFAULT 'agent'
        CHECK (identity_kind IN ('agent', 'engine'));

-- The exact legacy shield-enrol shape: launcher framework, no exec identity
-- (never an R42 discovered binary), no project (never an endpoint-project
-- enrol, which already resolved to `device:<host>`).
UPDATE agents
   SET identity_kind = 'engine'
 WHERE name = 'agentum-shield'
   AND framework = 'launcher'
   AND exec_hash IS NULL
   AND project_id IS NULL
   AND identity_kind = 'agent';
