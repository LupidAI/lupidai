# Dashboard Pages

The Agentum dashboard has 21 pages. All pages except `/login` require authentication.

---

## Overview (`/`)

**Purpose:** High-level security posture and system status at a glance.

**Key features:**
- Agent status summary cards (active / suspended / quarantined / decommissioned counts)
- Authorization decision chart (allow vs deny rate over time — Recharts)
- Recent audit events feed (last 10 events, auto-refreshed)
- Active alerts count with severity breakdown
- HITL pending approvals count with link to HITL page
- Quick-action buttons: Register Agent, View Alerts

**Data sources:** `GET /agents/stats`, `GET /audit`, `GET /alerts`, `GET /hitl/requests`
**Update interval:** 5 seconds

---

## Agents (`/agents`)

**Purpose:** Browse and manage all registered AI agents.

**Key features:**
- Sortable, filterable data table (TanStack React Table)
- Filter by status, trust level, search by name/email
- Per-agent action buttons: Kill, Suspend, Quarantine, Rotate, View Details
- Register Agent dialog (name, email, trust level form)
- Badge-colored status indicators (green=active, yellow=suspended, red=quarantined)

**Data sources:** `GET /agents`, `POST /agents`
**Update interval:** 5 seconds

---

## Agent Detail (`/agents/[id]`)

**Purpose:** Full detail view for a single agent with all available actions.

**Key features:**
- Agent metadata display (name, ID, status, trust level, owner, version)
- Action panel: Kill / Suspend / Activate / Quarantine / Rotate buttons
- Ed25519 public key display with copy button
- Recent audit events for this agent (paginated)
- Active sessions list
- Cedar policy viewer (link to Policies page)

**Data sources:** `GET /agents/{id}`, `GET /audit?agent_id=...`, `GET /sessions?agent_id=...`

---

## Sessions (`/sessions`)

**Purpose:** Monitor and manage all active JWT sessions.

**Key features:**
- Table of all sessions (agent name, status, started_at, network context)
- Filter by agent, status (active/ended/revoked)
- Terminate session button (per row)
- Session replay viewer: click a session to see its full audit event timeline
- Network context display (IP address, user agent)

**Data sources:** `GET /sessions`, `POST /sessions/{id}/end`, `GET /sessions/{id}/replay`
**Update interval:** 10 seconds

---

## Audit Log (`/audit`)

**Purpose:** Immutable log of every authorization decision.

**Key features:**
- Searchable, filterable event table
- Filter by: agent, event type (dropdown), outcome (allow/deny/error), time range (date picker)
- Risk score column with color coding
- PII detection badges (`[EMAIL]`, `[CREDIT_CARD]`, etc.)
- Click any row for full `detail` JSON in a side panel
- CSV export button for compliance

**Data sources:** `GET /audit` (with all filter params)
**Update interval:** 5 seconds (new events appear automatically)

---

## Alerts (`/alerts`)

**Purpose:** Security and operational alerts queue.

**Key features:**
- Alert table with severity badges (critical=red, high=orange, medium=yellow, low=blue, info=gray)
- Filter by severity, acknowledged/unacknowledged, agent
- Acknowledge button with note field
- Dead-letter queue tab (failed audit writes)
- Click alert for full detail JSON

**Data sources:** `GET /alerts`, `POST /alerts/{id}/ack`, `GET /alerts/dlq`
**Update interval:** 5 seconds

---

## Human-in-the-Loop (`/hitl`)

**Purpose:** Real-time approval queue for high-risk agent actions.

**Key features:**
- **Real-time SSE stream** — new requests appear instantly without polling
- Pending requests table showing: agent, action, resource, requested_at, expires_at
- Countdown timer per request (auto-expires and moves to expired tab)
- Approve/Deny decision dialog with required reason text field
- Decision history tab (past approved/denied/expired requests)
- Browser notification on new request (if permission granted)

**Data sources:** `GET /hitl/requests`, `GET /hitl/requests/stream` (SSE), `POST /hitl/requests/{id}/decide`

---

## Shadow Agents (`/shadow`)

**Purpose:** View AI agents detected by the gateway that are not registered.

**Key features:**
- Table of detected shadows (source IP, detected framework, first/last seen, request count)
- Framework detection badge (LangChain, CrewAI, AutoGen, Unknown)
- Promote button opens dialog to register the shadow as a real agent
- Filter by promoted/unregistered

**Data sources:** `GET /shadow`, `POST /shadow/{id}/promote`
**Update interval:** 30 seconds

---

## Policies (`/policies`)

**Purpose:** Manage Cedar authorization policies for each agent.

**Key features:**
- Agent selector dropdown
- Code editor for Cedar policy text (syntax highlighting)
- **Validate** button — checks Cedar syntax before saving
- **Simulate** panel — test (principal, action, resource) against current policy
- **Save** button — updates policy and shows new hash
- **Reload All** button (admin only) — hot-reloads all policies
- Policy hash display (SHA-256, copy button)

**Data sources:** `GET /policies`, `GET /policies/{agent_id}`, `PUT /policies/{agent_id}`, `POST /policies/simulate`, `POST /policies/reload`

---

## Vault (`/vault`)

**Purpose:** Manage encrypted credentials and issue ephemeral leases.

**Key features:**
- Credentials tab: table of all credentials (no values displayed — encrypted at rest)
- Store Credential dialog: agent selector, type, service name, value (hidden input)
- Leases tab: active/revoked/expired lease table with countdown timers
- Issue Lease dialog: credential selector, TTL input
- Revoke button per active lease
- Filter by agent or credential type

**Data sources:** `GET /vault/credentials`, `POST /vault/credentials`, `GET /vault/leases`, `POST /vault/leases`, `POST /vault/leases/{id}/revoke`

**Notable behaviors:**
- Credential value shown once at store time (not retrievable afterward)
- Lease value shown once at issuance (copy prompt)
- Countdown timer in lease rows (<2 min shows seconds remaining)
- Total card conditionally shows "Total for Agent" when filtering by agent UUID

---

## MCP Sessions (`/mcp`)

**Purpose:** Monitor MCP tool call sessions and history.

**Key features:**
- Active MCP sessions table (agent, server, session start, tool call count)
- Tool call history tab with filtering by tool name, outcome
- Terminate session button
- Arguments display (safe preview, hashed for audit)

**Data sources:** `GET /mcp/sessions`, `GET /mcp/tool-calls`, `POST /mcp/sessions/{id}/terminate`

---

## MCP Servers (`/mcp-servers`)

**Purpose:** Register and manage MCP servers, control agent access.

**Key features:**
- MCP server registry table (name, endpoint, description, created_at)
- Register Server dialog (name, endpoint, description)
- Per-server "Grant Access" button — opens dialog to select agent + allowed tools
- Access matrix view: which agents can access which servers with which tools
- Circuit breaker status indicator per server

**Data sources:** `GET /mcp/servers`, `POST /mcp/servers`, `POST /mcp/servers/{id}/access`

---

## Orphans (`/orphans`)

**Purpose:** Find inactive agents to clean up.

**Key features:**
- Configurable inactivity threshold (days selector)
- Table of orphan agents with last activity timestamp and days inactive
- Decommission button per agent (triggers kill switch)
- Sort by days inactive

**Data sources:** `GET /orphans?inactive_days=N`

---

## Compliance (`/compliance`)

**Purpose:** Generate compliance reports for regulatory frameworks.

**Key features:**
- Framework selector (SOC 2, PCI-DSS, HIPAA)
- Date range picker for report period
- Generate report button
- Report display: summary stats + control status table + findings
- Download as PDF button
- Export JSON button

**Data sources:** `GET /compliance?framework=...&from=...&to=...&format=json`

---

## Settings: Users (`/settings/users`)

**Purpose:** Manage operator accounts and RBAC roles within the tenant.

**Key features:**
- Operator table (email, full name, role, active status, created_by, created_at)
- Create Operator dialog (email, full name, password, role selector)
- Edit role dropdown (inline or dialog)
- Deactivate/reactivate toggle
- Role badge colors (superadmin=purple, admin=red, operator=blue, viewer=gray)

**Data sources:** `GET /operators`, `POST /operators`, `PUT /operators/{id}`, `DELETE /operators/{id}`
**Access:** Admin role required to manage operators; superadmin to assign superadmin role

---

## Settings: Tenants (`/settings/tenants`)

**Purpose:** Multi-tenant management (superadmin only).

**Key features:**
- Tenant table (name, tier, created_at, agent count, operator count)
- Create Tenant dialog
- Edit tier dropdown (free/starter/pro/enterprise)
- Delete tenant button (with confirmation — cascades all data)
- Tier badge with appropriate color

**Data sources:** `GET /tenants`, `POST /tenants`, `PUT /tenants/{id}`, `DELETE /tenants/{id}`
**Access:** Superadmin role required

---

## Devices (`/devices`)

**Purpose:** Manage registered endpoint devices governed by `agentum-shield shield`.

**Key features:**
- Device table (hostname, platform, OS version, enrolled_at, last_seen, status)
- Platform badge (Linux / macOS / Windows with icon)
- Device detail panel: tool policies, enforcement tier (eBPF / iptables / proxy), shield version
- Per-device tool policy editor: allowed_tools list or full Cedar policy override
- Deregister device button (removes enrollment, revokes CA trust)
- Filter by platform, status

**Data sources:** `GET /devices`, `GET /devices/:id`, `PUT /devices/:id/policies`, `DELETE /devices/:id`

---

## Kubernetes Clusters (`/clusters`)

**Purpose:** Register and manage Kubernetes clusters for agent governance.

**Key features:**
- Cluster registry table (name, endpoint, agent count, last sync)
- Register Cluster dialog (name, API server URL, auth credentials)
- Per-cluster agent list (which agents are running in this cluster)
- Delete cluster button

**Data sources:** `GET /clusters`, `POST /clusters`, `DELETE /clusters/:id`

---

## API Keys (`/api-keys`)

**Purpose:** Manage programmatic API keys for operator access to the REST API.

**Key features:**
- API key table (name, created_by, created_at, last_used_at, status)
- Create API Key dialog (name field; key shown once on creation — copy prompt)
- Revoke button per key (soft-delete with confirmation)
- Last used timestamp (populated when key is used in a request)
- Warning banner when no active keys exist

**Data sources:** `GET /api-keys`, `POST /api-keys`, `DELETE /api-keys/:id`
**Access:** Admin role required

**Note:** API key values are Argon2 PHC-hashed on creation. Values are **never stored** and are shown only once at creation time. Use the copy prompt or you'll need to create a new key.

---

## Settings: IdP (`/settings/idp`)

**Purpose:** Configure a per-tenant custom OIDC identity provider for verified-mode SDK enrollment.

**Key features:**
- Current IdP status (Zitadel default vs custom OIDC)
- Configure IdP form: issuer URL, client ID, client secret
- Test connection button (validates the OIDC discovery endpoint)
- Remove custom IdP button (reverts to Zitadel)
- Supported providers reference: Okta, Microsoft Entra ID, Google Workspace, Auth0, Keycloak

**Data sources:** `GET /settings/idp`, `PUT /settings/idp`, `DELETE /settings/idp`
**Access:** Admin role required

---

## Settings: SIEM (`/settings/siem`)

**Purpose:** Configure SIEM export and manage failed delivery queue.

**Key features:**

**Config tab:**
- SIEM format selector (CEF / Splunk HEC / JSON)
- Endpoint URL input
- Credentials input (token / username+password depending on format)
- Enable/disable toggle
- Test delivery button (sends a test event and shows response)

**Dead Letter Queue tab:**
- Table of failed deliveries (event_id, error, retry_count, last_failed_at)
- Retry button per row (immediate retry)
- Discard button per row (removes from DLQ)
- Retry All button
- Error message expansion

**Data sources:** `GET /siem/config`, `PUT /siem/config`, `GET /siem/dlq`, `POST /siem/dlq/:id/retry`, `DELETE /siem/dlq/:id`
**Access:** Admin role required

---

## Login (`/login`)

**Purpose:** Operator authentication.

**Key features:**
- Email + password form (react-hook-form + zod validation)
- Zitadel SSO button (if configured)
- Remember me checkbox
- Redirect to originally requested URL after login
- Error messages for invalid credentials

**Design:** Full-page centered card, Agentum logo, dark background with animated gradient
