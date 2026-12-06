"""
``AgentumAdminClient.tenant_audit_keys`` — per-tenant audit key rotation
(Sprint 2.5.1.2). Wraps ``POST /admin/tenant-audit-keys/:tenant_id/rotate``.

Rotation regenerates the tenant's HMAC salt and DEK; historical audit
rows keep the HMAC values they were stored with. Only new events go
through the new salt. SuperAdmin only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

from ..errors import AgentumError
from .http import _AdminHttpClient


@dataclass
class RotateTenantAuditKeysResponse:
    tenant_id: str
    dek_version: int
    rotated_at: str

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "RotateTenantAuditKeysResponse":
        return cls(
            tenant_id=str(raw.get("tenant_id", "")),
            dek_version=int(raw.get("dek_version", 0)),
            rotated_at=str(raw.get("rotated_at", "")),
        )


class TenantAuditKeysApi:
    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def rotate(self, tenant_id: str) -> RotateTenantAuditKeysResponse:
        """Rotate the HMAC salt + DEK for a tenant.

        Returns the new ``dek_version`` (monotonic counter) and
        ``rotated_at`` timestamp. Raises ``AgentumPermissionError`` on
        non-SuperAdmin callers and ``AgentumNotFoundError`` on unknown
        tenants.
        """
        if not tenant_id or not tenant_id.strip():
            raise AgentumError("tenant_id is required")
        raw = self._http.post(
            f"admin/tenant-audit-keys/{tenant_id}/rotate", body={}
        )
        return RotateTenantAuditKeysResponse.from_server(
            raw if isinstance(raw, dict) else {}
        )
