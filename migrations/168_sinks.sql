-- OPEN-45 S04: named per-tenant sink instances.
-- A "sink" is one delivery destination (a Slack channel, a generic
-- HTTPS-POST webhook, or a syslog/CEF target). Alert rules reference a
-- sink by name (`action.sinks = ["secops"]`); the dispatcher resolves the
-- name → encrypted config → a `SIEMDeliveryEngine` (retry / circuit-breaker
-- / DLQ already live in agentum-lifecycle::siem::delivery).
--
-- kind: slack | webhook | syslog
--   (webhook + syslog management lands in OPEN-45 Phase 2/3; the dispatcher
--    already knows how to build engines for all three so the column accepts
--    them now — see build_engine_from_sink_config()).
--
-- config_encrypted: AES-GCM JSON; AAD = "sink:{tenant_id}:{sink_id}"
--   Slack:   {"webhook_url":"https://hooks.slack.com/..."}
--   Webhook: {"url":"...","auth_kind":"header|hmac|none",
--             "header_name":"...","header_value":"...",
--             "hmac_secret":"...","body_template":"agentum_envelope|..."}
--   Syslog:  {"host":"...","port":6514,"protocol":"tcps|tcp|udp",
--             "format":"ocsf_json|cef"}
CREATE TABLE IF NOT EXISTS sinks (
    sink_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL,
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL
                       CHECK (kind IN ('slack','webhook','syslog')),
    config_encrypted TEXT NOT NULL,
    severity_floor   TEXT NOT NULL DEFAULT 'info'
                       CHECK (severity_floor IN ('info','warning','critical')),
    enabled          BOOLEAN NOT NULL DEFAULT true,
    created_by       TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS idx_sinks_tenant ON sinks (tenant_id);
