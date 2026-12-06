-- R12: durable per-(device, pubkey) endpoint audit chain state.
--
-- The in-memory `EndpointLogStore.devices` map is cleared on every central
-- restart. R11 fixed the cascade-on-divergence symptom; this migration
-- closes the loop by giving the registry a Postgres backing store so the
-- chain pin survives `docker-compose restart agentum`.
--
-- Two rows per device on the dual-chain endpoint deployment (R10): the
-- shield daemon and shield-proxy each sign segments with their own keypair.
CREATE TABLE IF NOT EXISTS endpoint_chain_state (
    device_id              TEXT        NOT NULL,
    pubkey_hex             TEXT        NOT NULL,
    tenant_id              TEXT        NOT NULL,
    last_seq               BIGINT      NOT NULL,
    last_merkle_root_hex   TEXT        NOT NULL,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id, pubkey_hex)
);
