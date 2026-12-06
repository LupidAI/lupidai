-- Device governance: devices table + tool policies + MCP access requests
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    machine_id TEXT,
    machine_hostname TEXT NOT NULL,
    platform TEXT NOT NULL,
    launcher_version TEXT,
    installed_agents TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    enrolled_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    last_heartbeat_at TEXT,
    heartbeat_seq INTEGER DEFAULT 0,
    policy_version TEXT NOT NULL DEFAULT 'v0',
    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
);

CREATE INDEX IF NOT EXISTS idx_devices_tenant ON devices (tenant_id);
CREATE INDEX IF NOT EXISTS idx_devices_machine ON devices (machine_id)
    WHERE machine_id IS NOT NULL;

-- Device tool policies (server-authored, pushed to devices)
CREATE TABLE IF NOT EXISTS device_tool_policies (
    policy_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    policy_version TEXT NOT NULL,
    allowed_tools TEXT NOT NULL DEFAULT '["*"]',
    blocked_tools TEXT NOT NULL DEFAULT '[]',
    allowed_providers TEXT NOT NULL DEFAULT '["openai","anthropic","google"]',
    allowed_mcp_servers TEXT NOT NULL DEFAULT '[]',
    argument_blocklist TEXT NOT NULL DEFAULT '[]',
    force_non_streaming INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
    updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
);

CREATE INDEX IF NOT EXISTS idx_device_policies_device ON device_tool_policies (device_id);

-- MCP access requests (HITL queue for new tool/MCP server access)
CREATE TABLE IF NOT EXISTS mcp_access_requests (
    request_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    requested_by TEXT NOT NULL,
    mcp_server_name TEXT NOT NULL,
    tool_name TEXT,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT,
    decided_at TEXT,
    created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
);

CREATE INDEX IF NOT EXISTS idx_mcp_access_tenant_status ON mcp_access_requests (tenant_id, status);
