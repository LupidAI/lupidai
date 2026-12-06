"""
Typed response models for the admin-plane SDK.

Dataclasses with ``from_dict`` classmethods that silently ignore unknown
keys — mirrors ``agentum_sdk.models`` conventions and keeps the SDK
forward-compatible when the server adds fields.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _from_dict(cls, d: dict):
    known = {f.name for f in dataclasses.fields(cls)}
    return cls(**{k: v for k, v in d.items() if k in known})


@dataclass
class WhoAmIResponse:
    """Response shape of ``GET /whoami``.

    Mirrors ``crates/agentum-api/src/routes/whoami.rs::WhoAmIResponse``.
    ``ip_allow_cidrs`` is intentionally omitted server-side.
    """

    email: str = ""
    role: str = ""
    tenant_id: str = ""
    agent_scope: Optional[str] = None
    scope_features: Optional[List[str]] = None
    expires_at: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "WhoAmIResponse":
        return _from_dict(cls, d)


@dataclass
class AgentPolicyRecord:
    """Server ``GET /policies/:agent_id`` response, normalised to the plan's contract.

    The server returns ``{agent_id, policy, note?}``; the SDK exposes
    ``source`` (plus optional ``note``) because callers care about the
    Cedar source text, not the wrapping envelope.
    """

    source: Optional[str] = None
    note: Optional[str] = None

    @classmethod
    def from_server(cls, d: dict) -> "AgentPolicyRecord":
        return cls(source=d.get("policy"), note=d.get("note"))


@dataclass
class MintApiKeyResponse:
    """Response from ``AgentumAdminClient.api_keys.mint()``.

    The server returns ``plaintext_key`` — the SDK exposes it as ``plaintext``
    so callers don't couple to the wire format. The ``plaintext`` is returned
    **exactly once**; store it immediately in your secrets manager.
    """

    id: str = ""
    plaintext: str = ""
    tenant_id: str = ""
    email: str = ""
    role: str = ""
    agent_scope: Optional[str] = None
    expires_at: Optional[str] = None
    created_at: str = ""

    @classmethod
    def from_server(cls, d: dict) -> "MintApiKeyResponse":
        return cls(
            id=d.get("id", ""),
            plaintext=d.get("plaintext_key", ""),
            tenant_id=d.get("tenant_id", ""),
            email=d.get("email", ""),
            role=d.get("role", ""),
            agent_scope=d.get("agent_scope"),
            expires_at=d.get("expires_at"),
            created_at=d.get("created_at", ""),
        )


@dataclass
class RotateApiKeyResponse:
    """Response from ``AgentumAdminClient.api_keys.rotate()``.

    Server returns snake_case (``new_key_id`` / ``new_key_plaintext`` /
    ``old_key_id`` / ``old_key_grace_until``) — SDK normalises to the
    stable camelCase-ish names chosen by the plan so future server
    refactors don't break callers.
    """

    new_key_id: str = ""
    new_plaintext: str = ""
    old_key_id: str = ""
    old_grace_until: str = ""

    @classmethod
    def from_server(cls, d: dict) -> "RotateApiKeyResponse":
        return cls(
            new_key_id=d.get("new_key_id", ""),
            new_plaintext=d.get("new_key_plaintext", ""),
            old_key_id=d.get("old_key_id", ""),
            old_grace_until=d.get("old_key_grace_until", ""),
        )


@dataclass
class ApiKeyMetadata:
    """One row of ``AgentumAdminClient.api_keys.list()``."""

    id: str = ""
    tenant_id: str = ""
    email: str = ""
    role: str = ""
    created_by: Optional[str] = None
    created_at: str = ""
    revoked_at: Optional[str] = None
    last_used_at: Optional[str] = None
    agent_scope: Optional[str] = None
    expires_at: Optional[str] = None
    ip_allow_cidrs: Optional[str] = None
    scope_features: Optional[str] = None
    rotated_to_id: Optional[str] = None
    grace_until: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "ApiKeyMetadata":
        return _from_dict(cls, d)


@dataclass
class McpAccessGrant:
    """Per-agent MCP access grant returned by grant/revoke operations."""

    server_id: str = ""
    agent_id: str = ""
    allowed_tools: List[str] = field(default_factory=list)
    created_at: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "McpAccessGrant":
        return _from_dict(cls, d)


@dataclass
class RegisterMcpServerResponse:
    """Result of ``AgentumAdminClient.mcp.register_server()``."""

    server_id: str = ""
    name: str = ""
    url: str = ""
    auth_type: str = ""
    status: str = ""
    has_api_key: bool = False
    # Sprint 2.4.3 (G29): surfaced when the server is an OAuth
    # client-credentials server. None/False for legacy servers.
    has_oauth_config: Optional[bool] = None
    oauth_token_url: Optional[str] = None
    oauth_scopes: Optional[str] = None
    # Sprint 2.4.6 (G47): external secrets manager binding. ``credential_source``
    # defaults to ``"static"`` when the server uses the legacy ``api_key`` path;
    # other values (``"aws_sm"``, ``"hashicorp"``, ``"azure_kv"``) indicate the
    # gateway resolves the credential at injection time from the named backend.
    credential_source: Optional[str] = None
    credential_ref: Optional[str] = None
    credential_cache_ttl_seconds: Optional[int] = None
    has_external_credential: Optional[bool] = None
    created_at: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "RegisterMcpServerResponse":
        return _from_dict(cls, d)


@dataclass
class AuditListResponse:
    """Envelope returned by ``GET /audit`` — normalised SDK contract."""

    events: List[Dict[str, Any]] = field(default_factory=list)
    total: int = 0
    page_count: int = 0
    limit: int = 0
    offset: int = 0

    @classmethod
    def from_server(cls, d: Any) -> "AuditListResponse":
        """Accept both the array-only legacy response and the paginated envelope."""
        if isinstance(d, list):
            return cls(events=d, total=len(d))
        if not isinstance(d, dict):
            return cls()
        return cls(
            events=d.get("events") or [],
            total=int(d.get("total", 0) or 0),
            page_count=int(d.get("page_count", 0) or 0),
            limit=int(d.get("limit", 0) or 0),
            offset=int(d.get("offset", 0) or 0),
        )


@dataclass
class OpenApiImportResponse:
    """Result of ``PoliciesApi.import_from_openapi()`` (Task 1.6.12 — G53).

    ``rules`` is the exact declarative rule list the server emitted; safe to
    feed straight into :meth:`PoliciesApi.apply_declarative`. ``applied_at``
    and ``policy_id`` are only populated on ``dry_run=False`` responses.
    """

    rules: List[Dict[str, Any]] = field(default_factory=list)
    compiled_cedar: str = ""
    endpoint_count: int = 0
    dry_run: bool = True
    applied_at: Optional[str] = None
    policy_id: Optional[str] = None

    @classmethod
    def from_server(cls, d: dict) -> "OpenApiImportResponse":
        return cls(
            rules=list(d.get("rules") or []),
            compiled_cedar=d.get("compiled_cedar", ""),
            endpoint_count=int(d.get("endpoint_count", 0) or 0),
            dry_run=bool(d.get("dry_run", True)),
            applied_at=d.get("applied_at"),
            policy_id=d.get("policy_id"),
        )


@dataclass
class ApplyDeclarativeResponse:
    """Result of ``PoliciesApi.apply_declarative()``.

    Server body is snake_case (``compiled_cedar`` / ``applied_at`` /
    ``policy_id``); Python keeps snake_case because it is the language-
    native convention. Fields are kept even if the server renames them
    because callers hold ``ApplyDeclarativeResponse`` objects across
    server upgrades.
    """

    compiled_cedar: str = ""
    applied_at: str = ""
    policy_id: str = ""

    @classmethod
    def from_server(cls, d: dict) -> "ApplyDeclarativeResponse":
        return cls(
            compiled_cedar=d.get("compiled_cedar", ""),
            applied_at=d.get("applied_at", ""),
            policy_id=d.get("policy_id", ""),
        )


__all__ = [
    "WhoAmIResponse",
    "AgentPolicyRecord",
    "MintApiKeyResponse",
    "RotateApiKeyResponse",
    "ApiKeyMetadata",
    "McpAccessGrant",
    "RegisterMcpServerResponse",
    "AuditListResponse",
    "ApplyDeclarativeResponse",
    "OpenApiImportResponse",
]
