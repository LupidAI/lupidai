-- Migration 026: Add CHECK constraints for enum-like columns.
--
-- Application-layer validation already rejects invalid values (see agents.rs:255-259,
-- operators.rs:283, etc.), but database-level constraints provide defense-in-depth:
-- direct SQL writes, migration bugs, or future code paths cannot corrupt enum columns.
--
-- All constraints use NOT VALID + VALIDATE to avoid full-table locks on large tables.

-- agents.status
ALTER TABLE agents
    ADD CONSTRAINT agents_status_check CHECK (
        status IN ('provisioning', 'active', 'suspended', 'quarantined', 'decommissioned')
    ) NOT VALID;
ALTER TABLE agents VALIDATE CONSTRAINT agents_status_check;

-- agents.trust_level
ALTER TABLE agents
    ADD CONSTRAINT agents_trust_level_check CHECK (
        trust_level IN ('low', 'medium', 'high')
    ) NOT VALID;
ALTER TABLE agents VALIDATE CONSTRAINT agents_trust_level_check;

-- sessions.status
ALTER TABLE sessions
    ADD CONSTRAINT sessions_status_check CHECK (
        status IN ('active', 'pending', 'ended')
    ) NOT VALID;
ALTER TABLE sessions VALIDATE CONSTRAINT sessions_status_check;

-- approval_requests.status
ALTER TABLE approval_requests
    ADD CONSTRAINT approval_requests_status_check CHECK (
        status IN ('pending', 'approved', 'denied', 'timeout')
    ) NOT VALID;
ALTER TABLE approval_requests VALIDATE CONSTRAINT approval_requests_status_check;

-- alerts.severity
ALTER TABLE alerts
    ADD CONSTRAINT alerts_severity_check CHECK (
        severity IN ('info', 'warning', 'critical')
    ) NOT VALID;
ALTER TABLE alerts VALIDATE CONSTRAINT alerts_severity_check;

-- operators.role
ALTER TABLE operators
    ADD CONSTRAINT operators_role_check CHECK (
        role IN ('viewer', 'operator', 'admin', 'superadmin')
    ) NOT VALID;
ALTER TABLE operators VALIDATE CONSTRAINT operators_role_check;

-- operators.is_active
ALTER TABLE operators
    ADD CONSTRAINT operators_is_active_check CHECK (
        is_active IN (0, 1)
    ) NOT VALID;
ALTER TABLE operators VALIDATE CONSTRAINT operators_is_active_check;
