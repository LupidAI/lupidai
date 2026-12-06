-- R12 follow-up: scope endpoint chain state PK by tenant_id.
-- 
-- Migration 092 used PK (device_id, pubkey_hex). On central, the ingest
-- handler reads tenant_id from the event payload, so a malicious shipper
-- claiming another tenant's (device_id, pubkey_hex) would UPSERT and
-- overwrite the legitimate row. Cross-tenant uniqueness is a security
-- bug per migrations rule #8. Widen the PK to include tenant_id so the
-- DB layer enforces per-tenant isolation. The in-memory map is widened
-- in lockstep (see crates/agentum-api/src/routes/endpoint_logs.rs).
ALTER TABLE endpoint_chain_state DROP CONSTRAINT IF EXISTS endpoint_chain_state_pkey;
ALTER TABLE endpoint_chain_state ADD PRIMARY KEY (tenant_id, device_id, pubkey_hex);
