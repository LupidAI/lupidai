"""
``AgentumAdminClient`` — the admin / management-plane SDK surface.

Keeps the runtime ``AgentumClient`` free of admin-only verbs (policy CRUD,
MCP server registration, API-key minting). A webapp that only needs
runtime auth flows can import ``AgentumClient`` and never load this
module.

```python
from agentum_sdk import AgentumAdminClient

admin = AgentumAdminClient(
    base_url="http://localhost:7071",
    api_key=os.environ["AGENTUM_ADMIN_KEY"],
)
admin.policies.put("agent-uuid", "permit(principal, action, resource);")
admin.close()
```

All admin verbs require ``Admin`` role or higher. Scoped keys are
rejected for cross-agent operations; see per-method docstrings and
``routes/agents.rs``, ``routes/mcp_servers.rs`` for the enforcement
logic.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional, Union

from ..errors import AgentumError
from .agents import AgentsApi
from .api_keys import ApiKeysApi
from .http import _AdminHttpClient
from .mcp import McpApi
from .policies import PoliciesApi
from .retention import RetentionApi
from .tenant_audit_keys import TenantAuditKeysApi
from .tenant_classifications import TenantClassificationsApi
from .data_subjects import DataSubjectsApi


class AgentumAdminClient:
    """Thin admin-plane wrapper around the Agentum v1 REST API.

    Args:
        base_url: Root URL of the Agentum API server, e.g. ``http://localhost:7071``.
        api_key:  Admin API key sent as ``X-API-Key``. Required for most
                  admin verbs; pass ``token=`` instead to use a Bearer JWT.
        token:    Bearer JWT (alternative to ``api_key``).
        tenant_id: Sent as ``X-Tenant-ID`` when set.
        timeout:  Per-request timeout in seconds (default 15).
        retries:  Retry budget on 429 / 5xx + transport errors (default 3).
        retry_delay: Base backoff in seconds (exponential: delay * 2^n).
        default_headers: Extra headers added to every request.
        verify_ssl: Passed through to ``requests.Session.verify``.
        ca_bundle: Path to a CA bundle; overrides ``verify_ssl`` when set.
        token_refresh_fn: Optional ``() -> Optional[str]`` callback invoked
                  once on HTTP 401. On success, its return value is installed
                  as the new Bearer token and the failing request is retried.
    """

    def __init__(
        self,
        *,
        base_url: str,
        api_key: Optional[str] = None,
        token: Optional[str] = None,
        tenant_id: Optional[str] = None,
        timeout: float = 15.0,
        retries: int = 3,
        retry_delay: float = 0.25,
        default_headers: Optional[Mapping[str, str]] = None,
        verify_ssl: Union[bool, str] = True,
        ca_bundle: Optional[str] = None,
        token_refresh_fn: Optional[Callable[[], Optional[str]]] = None,
    ) -> None:
        self._http = _AdminHttpClient(
            base_url=base_url,
            api_key=api_key,
            token=token,
            tenant_id=tenant_id,
            timeout=timeout,
            retries=retries,
            retry_delay=retry_delay,
            default_headers=default_headers,
            verify_ssl=verify_ssl,
            ca_bundle=ca_bundle,
            token_refresh_fn=token_refresh_fn,
        )
        self.agents = AgentsApi(self._http)
        self.policies = PoliciesApi(self._http)
        self.mcp = McpApi(self._http)
        self.api_keys = ApiKeysApi(self._http)
        self.retention = RetentionApi(self._http)
        self.tenant_audit_keys = TenantAuditKeysApi(self._http)
        self.tenant_classifications = TenantClassificationsApi(self._http)
        self.data_subjects = DataSubjectsApi(self._http)

    # ── Auth helpers ───────────────────────────────────────────────────

    def set_token(self, token: Optional[str]) -> None:
        """Set the Bearer JWT (alternative to the initial ``api_key``)."""
        self._http.set_token(token)

    def clear_token(self) -> None:
        self._http.clear_token()

    def set_token_refresh_fn(
        self, fn: Optional[Callable[[], Optional[str]]]
    ) -> None:
        self._http.set_token_refresh_fn(fn)

    # ── Bulk onboarding (Sprint 1.6.1) ─────────────────────────────────

    def bootstrap(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        """Atomic idempotent bulk onboarding.

        One call provisions an agent plus its MCP servers, grants,
        declarative policies, and API keys. Safe to re-run from Terraform /
        CI — each sub-resource is upserted by stable key (agent.name,
        mcp_server.name, api_key.label). Existing resources come back with
        ``created=False``; newly-minted API keys come back with
        ``plaintext_key`` set (one-shot — plaintext is never re-surfaced).

        ``spec`` accepts either camelCase (TS-style) or snake_case keys.
        The response is always snake_case (matches the server contract).
        """
        wire = _bootstrap_to_wire(spec)
        return self._http.post("admin/bootstrap", body=wire)

    # ── Lifecycle ──────────────────────────────────────────────────────

    def close(self) -> None:
        """Release the underlying HTTP session. Safe to call multiple times."""
        self._http.close()

    def __enter__(self) -> "AgentumAdminClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


# ── Bootstrap wire marshalling ─────────────────────────────────────────
# The SDK accepts both camelCase (TS parity) and snake_case keys in the
# top-level ``spec`` dict. The server always expects snake_case on the
# wire, so we normalise here once.

_CAMEL_TO_SNAKE = {
    "ownerEmail": "owner_email",
    "ownerTeam": "owner_team",
    "declaredTools": "declared_tools",
    "dataClasses": "data_classes",
    "policyProfile": "policy_profile",
    "trustLevel": "trust_level",
    "mcpServers": "mcp_servers",
    "mcpServerName": "mcp_server_name",
    "allowedTools": "allowed_tools",
    "headerName": "header_name",
    "apiKeys": "api_keys",
    "agentScope": "agent_scope",
    "expiresAt": "expires_at",
    "ipAllowCidrs": "ip_allow_cidrs",
    "scopeFeatures": "scope_features",
    "platformAction": "platform_action",
}


def _rekey(value: Any) -> Any:
    """Recursively map known camelCase keys to snake_case.

    Leaves unknown keys alone (so e.g. ``policies.rules[].path_like`` keeps
    its existing canonical-snake-case contract from Sprint 1.4). Lists are
    walked element-wise; scalars pass through.
    """
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            snake = _CAMEL_TO_SNAKE.get(k, k)
            out[snake] = _rekey(v)
        return out
    if isinstance(value, list):
        return [_rekey(x) for x in value]
    return value


def _bootstrap_to_wire(spec: Dict[str, Any]) -> Dict[str, Any]:
    wire = _rekey(spec)
    # Sanity check: the required ``agent`` key must survive rekey.
    if "agent" not in wire or not isinstance(wire["agent"], dict):
        raise AgentumError("bootstrap spec: missing or invalid 'agent' section")
    return wire


# Explicit re-export — keeps ``from agentum_sdk.admin.client import
# _bootstrap_to_wire`` stable for future helper tests.
__all__: List[str] = ["AgentumAdminClient"]
