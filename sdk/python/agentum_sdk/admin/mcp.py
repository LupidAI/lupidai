"""
``AgentumAdminClient.mcp`` — MCP server registry and per-agent access.

Wraps ``POST /mcp/servers``, ``PUT /mcp/servers/:id``,
``DELETE /mcp/servers/:id``, ``POST /mcp/servers/:server_id/access``, and
``DELETE /mcp/servers/:server_id/access/:agent_id``.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .http import _AdminHttpClient
from .models import McpAccessGrant, RegisterMcpServerResponse


class McpApi:
    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def register_server(
        self,
        *,
        name: str,
        url: str,
        description: Optional[str] = None,
        auth_type: Optional[str] = None,
        auth_header_name: Optional[str] = None,
        api_key: Optional[str] = None,
        status: Optional[str] = None,
        oauth_client_id: Optional[str] = None,
        oauth_client_secret: Optional[str] = None,
        oauth_token_url: Optional[str] = None,
        oauth_scopes: Optional[str] = None,
        credential_source: Optional[str] = None,
        credential_ref: Optional[str] = None,
        credential_cache_ttl_seconds: Optional[int] = None,
    ) -> RegisterMcpServerResponse:
        """Register a new MCP server.

        Requires ``Admin`` role; scoped keys are rejected server-side
        (``routes/mcp_servers.rs::register_server``).

        For OAuth 2.0 client-credentials servers (Sprint 2.4.3 — G29)
        set ``auth_type="oauth2_cc"`` and pass ``oauth_client_id``,
        ``oauth_client_secret``, ``oauth_token_url`` (plus optional
        ``oauth_scopes``). Prefer :py:meth:`register_oauth_server` for
        better keyword-argument ergonomics.

        For external secrets manager-backed servers (Sprint 2.4.6 — G47)
        set ``credential_source`` to one of ``"aws_sm"``/``"hashicorp"``/
        ``"azure_kv"`` plus ``credential_ref`` and leave ``api_key`` unset.
        Prefer :py:meth:`register_with_external_credential` for the typed
        keyword-argument ergonomics.
        """
        body: Dict[str, Any] = {"name": name, "url": url}
        if description is not None:
            body["description"] = description
        if auth_type is not None:
            body["auth_type"] = auth_type
        if auth_header_name is not None:
            body["auth_header_name"] = auth_header_name
        if api_key is not None:
            body["api_key"] = api_key
        if status is not None:
            body["status"] = status
        if oauth_client_id is not None:
            body["oauth_client_id"] = oauth_client_id
        if oauth_client_secret is not None:
            body["oauth_client_secret"] = oauth_client_secret
        if oauth_token_url is not None:
            body["oauth_token_url"] = oauth_token_url
        if oauth_scopes is not None:
            body["oauth_scopes"] = oauth_scopes
        if credential_source is not None:
            body["credential_source"] = credential_source
        if credential_ref is not None:
            body["credential_ref"] = credential_ref
        if credential_cache_ttl_seconds is not None:
            body["credential_cache_ttl_seconds"] = credential_cache_ttl_seconds
        d = self._http.post("mcp/servers", body=body)
        return RegisterMcpServerResponse.from_dict(d)

    def register_with_external_credential(
        self,
        *,
        name: str,
        url: str,
        source: str,
        ref: str,
        auth_type: str = "bearer",
        auth_header_name: Optional[str] = None,
        description: Optional[str] = None,
        status: Optional[str] = None,
        cache_ttl_seconds: Optional[int] = None,
    ) -> RegisterMcpServerResponse:
        """Register an MCP server whose credential is resolved at
        injection time from an external secrets manager (Sprint 2.4.6 —
        G47). Rotate the secret in the backend; the gateway picks up the
        new value within ``cache_ttl_seconds`` (default 300 s) without
        an Agentum API call.

        Raises ``ValueError`` when ``source`` or ``ref`` is missing.
        """
        if source not in ("aws_sm", "hashicorp", "azure_kv"):
            raise ValueError(
                "register_with_external_credential: source must be 'aws_sm', 'hashicorp', or 'azure_kv'"
            )
        if not (ref and ref.strip()):
            raise ValueError("register_with_external_credential: ref is required")
        return self.register_server(
            name=name,
            url=url,
            description=description,
            auth_type=auth_type,
            auth_header_name=auth_header_name,
            status=status,
            credential_source=source,
            credential_ref=ref,
            credential_cache_ttl_seconds=cache_ttl_seconds,
        )

    def register_oauth_server(
        self,
        *,
        name: str,
        url: str,
        client_id: str,
        client_secret: str,
        token_url: str,
        scopes: Optional[str] = None,
        description: Optional[str] = None,
        auth_header_name: Optional[str] = None,
        status: Optional[str] = None,
    ) -> RegisterMcpServerResponse:
        """Register an MCP server that authenticates via OAuth 2.0
        client-credentials.

        The gateway fetches and auto-refreshes the access token — the
        agent never sees a 401 from an expired token.

        Raises ``ValueError`` if any required OAuth field is empty.
        """
        if not (client_id and client_id.strip()):
            raise ValueError("register_oauth_server: client_id is required")
        if not client_secret:
            raise ValueError("register_oauth_server: client_secret is required")
        if not (token_url and token_url.strip()):
            raise ValueError("register_oauth_server: token_url is required")
        return self.register_server(
            name=name,
            url=url,
            description=description,
            auth_type="oauth2_cc",
            auth_header_name=auth_header_name,
            status=status,
            oauth_client_id=client_id,
            oauth_client_secret=client_secret,
            oauth_token_url=token_url,
            oauth_scopes=scopes,
        )

    def update_server(
        self,
        server_id: str,
        *,
        name: Optional[str] = None,
        url: Optional[str] = None,
        description: Optional[str] = None,
        auth_type: Optional[str] = None,
        auth_header_name: Optional[str] = None,
        api_key: Optional[str] = None,
        status: Optional[str] = None,
    ) -> RegisterMcpServerResponse:
        """Patch a registered MCP server. Requires ``Admin`` role."""
        body: Dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if url is not None:
            body["url"] = url
        if description is not None:
            body["description"] = description
        if auth_type is not None:
            body["auth_type"] = auth_type
        if auth_header_name is not None:
            body["auth_header_name"] = auth_header_name
        if api_key is not None:
            body["api_key"] = api_key
        if status is not None:
            body["status"] = status
        d = self._http.put(f"mcp/servers/{server_id}", body=body)
        return RegisterMcpServerResponse.from_dict(d)

    def delete_server(self, server_id: str) -> None:
        """Delete an MCP server. Scoped keys are rejected."""
        self._http.delete(f"mcp/servers/{server_id}")

    def grant_access(
        self, server_id: str, agent_id: str, allowed_tools: List[str]
    ) -> McpAccessGrant:
        """Grant *agent_id* access to *server_id*.

        Pass ``["*"]`` to allow all tools.
        """
        d = self._http.post(
            f"mcp/servers/{server_id}/access",
            body={"agent_id": agent_id, "allowed_tools": list(allowed_tools)},
        )
        return McpAccessGrant.from_dict(d if isinstance(d, dict) else {})

    def revoke_access(self, server_id: str, agent_id: str) -> None:
        """Revoke *agent_id*'s access to *server_id*."""
        self._http.delete(f"mcp/servers/{server_id}/access/{agent_id}")
