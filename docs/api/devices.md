# Devices

The Devices API manages endpoint devices (developer laptops, CI runners, Kubernetes nodes) enrolled in Agentum governance via `agentum-shield shield`. Each device can have per-device tool policy overrides that apply on top of the per-agent policies.

---

## Endpoints

### List Devices

```
GET /api/v1/devices
```

**Query parameters:**
- `platform` — filter by `linux`, `macos`, `windows`
- `status` — filter by `active`, `deregistered`

**Response:**
```json
[
  {
    "device_id": "550e8400-e29b-41d4-a716-446655440000",
    "tenant_id": "00000000-...",
    "name": "alice-macbook",
    "platform": "macos",
    "os_version": "macOS 15.2",
    "hostname": "alice-macbook.local",
    "enrolled_at": "2025-01-01T00:00:00Z",
    "last_seen": "2025-01-15T10:23:00Z",
    "status": "active"
  }
]
```

---

### Get Device

```
GET /api/v1/devices/:device_id
```

Returns device details including current tool policies.

**Response:**
```json
{
  "device_id": "550e8400-...",
  "name": "alice-macbook",
  "platform": "macos",
  "os_version": "macOS 15.2",
  "hostname": "alice-macbook.local",
  "enrolled_at": "2025-01-01T00:00:00Z",
  "last_seen": "2025-01-15T10:23:00Z",
  "status": "active",
  "tool_policy": {
    "allowed_tools": ["search", "read_file", "write_file"],
    "cedar_policy": null
  }
}
```

---

### Register Device

```
POST /api/v1/devices
```

Typically called by `agentum-shield shield` during enrollment. Can also be pre-registered by operators.

**Request body:**
```json
{
  "name": "ci-runner-01",
  "platform": "linux",
  "os_version": "Ubuntu 24.04",
  "hostname": "runner-01.corp.internal"
}
```

**Response (201 Created):**
```json
{
  "device_id": "660e8400-...",
  "name": "ci-runner-01",
  "enrolled_at": "2025-01-15T10:30:00Z"
}
```

---

### Update Device Tool Policies

```
PUT /api/v1/devices/:device_id/policies
```

Set per-device tool restrictions. These are applied **in addition to** the agent-level Cedar policy (most restrictive wins).

**Request body:**
```json
{
  "allowed_tools": ["search", "read_file"],
  "cedar_policy": null
}
```

Or with a full Cedar policy override:

```json
{
  "allowed_tools": null,
  "cedar_policy": "permit(principal, action in [Agentum::Action::\"tool:search\"], resource) when { principal.status == \"active\" };"
}
```

**Response:** `200 OK` with updated policy

---

### Deregister Device

```
DELETE /api/v1/devices/:device_id
```

Marks the device as `deregistered`. The Shield daemon will be notified and stop accepting policy from the gateway.

**Response:** `204 No Content`

---

## Dashboard

The `/devices` dashboard page shows all registered devices with:
- Platform icons (Linux penguin, Apple logo, Windows logo)
- Last-seen timestamp and staleness indicator (yellow if >24h, red if >7d)
- Inline tool policy editor
- Enforcement tier badge (eBPF / iptables / proxy-only)

---

## Device Tool Policies

Per-device policies allow you to restrict tools at the machine level, independent of the agent's own policy. Example use case: allow `stripe.*` tools for agents generally, but restrict them on developer laptops that don't have production access.

```
Effective policy = agent Cedar policy ∩ device tool policy

If agent Cedar policy allows tool:stripe.charges.create
AND device allows_tools = ["search", "read_file"]
→ stripe.charges.create is BLOCKED (not in device allowed_tools)
```

The `allowed_tools` list supports the same wildcard syntax as the gateway:
- `"*"` — all tools allowed (no device restriction)
- `"stripe.*"` — all Stripe tools
- `"search"` — exact match only
