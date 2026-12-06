"""
``AgentumAdminClient.api_keys`` — tenant-plane API key CRUD.

Wraps ``POST /tenant/api-keys``, ``GET /tenant/api-keys``,
``DELETE /tenant/api-keys/:id``, ``POST /tenant/api-keys/:id/rotate``.

**Response normalisation:** the server returns snake-case
(``plaintext_key``, ``new_key_id``, ``new_key_plaintext``,
``old_key_id``, ``old_key_grace_until``). The SDK normalises these to a
stable contract (``plaintext`` on mint, ``new_key_id`` / ``new_plaintext`` /
``old_key_id`` / ``old_grace_until`` on rotate) so future server refactors
don't break callers.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from .http import _AdminHttpClient
from .models import ApiKeyMetadata, MintApiKeyResponse, RotateApiKeyResponse


class ApiKeysApi:
    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def mint(
        self,
        *,
        email: str,
        role: str,
        tenant_id: Optional[str] = None,
        agent_scope: Optional[str] = None,
        expires_at: Optional[str] = None,
        ip_allow_cidrs: Optional[Iterable[str]] = None,
        scope_features: Optional[Iterable[str]] = None,
    ) -> MintApiKeyResponse:
        """Mint a new API key. The plaintext is returned **exactly once** —
        there is no way to recover it later. Store it in your secrets
        manager immediately.

        ``role``: one of ``superadmin`` | ``admin`` | ``operator`` |
        ``viewer`` | ``auditor``.

        ``expires_at`` must be an RFC 3339 timestamp.
        """
        body: Dict[str, Any] = {"email": email, "role": role}
        if tenant_id is not None:
            body["tenant_id"] = tenant_id
        if agent_scope is not None:
            body["agent_scope"] = agent_scope
        if expires_at is not None:
            body["expires_at"] = expires_at
        if ip_allow_cidrs is not None:
            body["ip_allow_cidrs"] = list(ip_allow_cidrs)
        if scope_features is not None:
            body["scope_features"] = list(scope_features)
        raw = self._http.post("tenant/api-keys", body=body)
        return MintApiKeyResponse.from_server(raw if isinstance(raw, dict) else {})

    def revoke(self, key_id: str) -> None:
        """Revoke an API key. Idempotent on already-revoked keys."""
        self._http.delete(f"tenant/api-keys/{key_id}")

    def rotate(
        self, key_id: str, grace_seconds: Optional[int] = None
    ) -> RotateApiKeyResponse:
        """Rotate an API key.

        Mints a new plaintext and starts a grace window (default 24h
        server-side) during which both the old and new keys authenticate.
        Pass ``grace_seconds`` to override.
        """
        body: Dict[str, Any] = {}
        if grace_seconds is not None:
            body["grace_seconds"] = grace_seconds
        raw = self._http.post(f"tenant/api-keys/{key_id}/rotate", body=body)
        return RotateApiKeyResponse.from_server(raw if isinstance(raw, dict) else {})

    def list(self) -> List[ApiKeyMetadata]:
        """List API keys visible to the caller.

        SuperAdmins see all tenants; tenant Admins see their own tenant only.
        """
        raw = self._http.get("tenant/api-keys")
        rows: List[Any]
        if isinstance(raw, list):
            rows = raw
        elif isinstance(raw, dict):
            rows = raw.get("keys") or raw.get("items") or []
        else:
            rows = []
        return [ApiKeyMetadata.from_dict(r) for r in rows if isinstance(r, dict)]
