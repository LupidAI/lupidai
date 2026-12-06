-- B2 (unified end-user spine): customer_id on the canonical agent_users
-- registry so the customer -> user -> session -> tier join exists. The
-- customer dimension is the agent's identity_model.primary_key value; the
-- session-upsert write path fills this fill-once (ON CONFLICT COALESCE),
-- mirroring how `tier` was added in migration 196. Additive, nullable;
-- existing rows stay NULL until the user is next seen. `scope_index` is
-- untouched (it stays the per-scope-capability aggregate).
ALTER TABLE agent_users ADD COLUMN IF NOT EXISTS customer_id TEXT;
CREATE INDEX IF NOT EXISTS agent_users_customer_idx
  ON agent_users (tenant_id, agent_id, customer_id);
