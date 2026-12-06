"""
``AgentumAdminClient.tenant_classifications`` — per-tenant custom field
classification rules (Sprint 2.5.2.2). Rules flow into the Stage-1 audit
masking annotator alongside the built-in email/SSN/CC/phone scanner.

Rule shapes (mirrors the server ``routes/tenant_classifications.rs``):

- ``pattern`` only            → regex match anywhere inside ``detail``.
- ``pattern`` + ``field_paths`` → regex match only at the given paths.
- ``field_paths`` only        → always flag those paths regardless of value.

The masking mode per label is configured through the tenant's compliance
overrides (``by_label: {"PHI:MRN": "encrypt"}``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..errors import AgentumError
from .http import _AdminHttpClient

# Accepted sensitivity tiers (wire-compatible with ``FieldSensitivity``).
SENSITIVITY_TIERS = ("public", "internal", "pii", "phi", "pci", "secret")


# Sentinel so callers can distinguish "pattern not specified" (keep) from
# "pattern explicitly None" (clear).
class _Unset:
    def __repr__(self) -> str:  # pragma: no cover - debug only
        return "<UNSET>"


_UNSET = _Unset()


@dataclass
class ClassificationRecord:
    id: str
    tenant_id: str
    label: str
    pattern: Optional[str]
    field_paths: List[str]
    sensitivity: str
    created_at: str
    updated_at: str

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "ClassificationRecord":
        return cls(
            id=str(raw.get("id", "")),
            tenant_id=str(raw.get("tenant_id", "")),
            label=str(raw.get("label", "")),
            pattern=raw.get("pattern"),
            field_paths=list(raw.get("field_paths") or []),
            sensitivity=str(raw.get("sensitivity", "pii")),
            created_at=str(raw.get("created_at", "")),
            updated_at=str(raw.get("updated_at", "")),
        )


@dataclass
class ClassificationMatch:
    field_path: str
    labels: List[str]
    sensitivity: str

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "ClassificationMatch":
        return cls(
            field_path=str(raw.get("field_path", "")),
            labels=list(raw.get("labels") or []),
            sensitivity=str(raw.get("sensitivity", "pii")),
        )


@dataclass
class ListClassificationsResponse:
    tenant_id: str
    count: int
    classifications: List[ClassificationRecord] = field(default_factory=list)

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "ListClassificationsResponse":
        return cls(
            tenant_id=str(raw.get("tenant_id", "")),
            count=int(raw.get("count", 0)),
            classifications=[
                ClassificationRecord.from_server(r)
                for r in (raw.get("classifications") or [])
                if isinstance(r, dict)
            ],
        )


@dataclass
class TestClassificationResponse:
    tenant_id: str
    matches: List[ClassificationMatch] = field(default_factory=list)

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "TestClassificationResponse":
        return cls(
            tenant_id=str(raw.get("tenant_id", "")),
            matches=[
                ClassificationMatch.from_server(m)
                for m in (raw.get("matches") or [])
                if isinstance(m, dict)
            ],
        )


def _validate_sensitivity(raw: Optional[str]) -> None:
    if raw is None:
        return
    if raw not in SENSITIVITY_TIERS:
        raise AgentumError(
            f"unknown sensitivity '{raw}' — accepted: {', '.join(SENSITIVITY_TIERS)}"
        )


class TenantClassificationsApi:
    """CRUD + dry-run for a tenant's custom classification rules."""

    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def list(self, tenant_id: str) -> ListClassificationsResponse:
        """List all classification rules for ``tenant_id``."""
        _require_tenant_id(tenant_id)
        raw = self._http.get(f"admin/tenant-classifications/{tenant_id}")
        return ListClassificationsResponse.from_server(
            raw if isinstance(raw, dict) else {}
        )

    def create(
        self,
        tenant_id: str,
        *,
        label: str,
        pattern: Optional[str] = None,
        field_paths: Optional[List[str]] = None,
        sensitivity: Optional[str] = None,
    ) -> ClassificationRecord:
        """Create a new rule. Either ``pattern`` or non-empty ``field_paths``
        must be provided. ``sensitivity`` defaults to ``"pii"`` server-side.
        """
        _require_tenant_id(tenant_id)
        if not label or not label.strip():
            raise AgentumError("label is required")
        if (pattern is None or pattern == "") and (
            not field_paths or len(field_paths) == 0
        ):
            raise AgentumError(
                "classification rule requires either `pattern` or non-empty `field_paths`"
            )
        _validate_sensitivity(sensitivity)

        body: Dict[str, Any] = {"label": label}
        if pattern is not None:
            body["pattern"] = pattern
        if field_paths is not None:
            body["field_paths"] = list(field_paths)
        if sensitivity is not None:
            body["sensitivity"] = sensitivity

        raw = self._http.post(
            f"admin/tenant-classifications/{tenant_id}", body=body
        )
        return ClassificationRecord.from_server(
            raw if isinstance(raw, dict) else {}
        )

    def update(
        self,
        tenant_id: str,
        rule_id: str,
        *,
        label: Optional[str] = None,
        # Triple-state for pattern: caller didn't set → keep; caller set to
        # None → clear (server will null the column); caller set to str → update.
        pattern: Any = _UNSET,
        field_paths: Optional[List[str]] = None,
        sensitivity: Optional[str] = None,
    ) -> ClassificationRecord:
        """Partial update. Fields not named in the call keep their current
        value. Pass ``pattern=None`` to explicitly clear the regex.
        """
        _require_tenant_id(tenant_id)
        if not rule_id or not rule_id.strip():
            raise AgentumError("rule_id is required")
        _validate_sensitivity(sensitivity)

        body: Dict[str, Any] = {}
        if label is not None:
            body["label"] = label
        if pattern is not _UNSET:
            body["pattern"] = pattern
        if field_paths is not None:
            body["field_paths"] = list(field_paths)
        if sensitivity is not None:
            body["sensitivity"] = sensitivity

        raw = self._http.put(
            f"admin/tenant-classifications/{tenant_id}/{rule_id}",
            body=body,
        )
        return ClassificationRecord.from_server(
            raw if isinstance(raw, dict) else {}
        )

    def delete(self, tenant_id: str, rule_id: str) -> None:
        """Delete a rule. Raises ``AgentumNotFoundError`` if missing."""
        _require_tenant_id(tenant_id)
        if not rule_id or not rule_id.strip():
            raise AgentumError("rule_id is required")
        self._http.delete(
            f"admin/tenant-classifications/{tenant_id}/{rule_id}"
        )

    def test(
        self, tenant_id: str, detail: Any
    ) -> TestClassificationResponse:
        """Dry-run: feed a sample ``detail`` through the tenant's rule set
        (plus the built-in PII scanner) and return per-field labels +
        effective sensitivity. Useful for "would this rule match?" previews.
        """
        _require_tenant_id(tenant_id)
        raw = self._http.post(
            f"admin/tenant-classifications/{tenant_id}/test",
            body={"detail": detail},
        )
        return TestClassificationResponse.from_server(
            raw if isinstance(raw, dict) else {}
        )


# ─── Helpers ───────────────────────────────────────────────────────────────


def _require_tenant_id(tenant_id: str) -> None:
    if not tenant_id or not tenant_id.strip():
        raise AgentumError("tenant_id is required")
