"""
``AgentumAdminClient.retention`` — tiered retention engine (Sprint 2.5.3.1).

Wraps three server routes:

* ``GET  /retention/status``   — snapshot the hot + cold tier sizes.
* ``POST /retention/run-now``  — synchronously tick one tenant.
* ``GET  /audit/cold``         — decompress cold files matching a window.

Hot tier = ClickHouse ``audit_events``; cold tier = zstd-compressed
JSONL files under
``<retention_cold_storage_dir>/<tenant_id>/<yyyy-mm>/<uuid>.jsonl.zst``.
Per-tenant thresholds flow from the compliance profile's
``retention_hot_days`` / ``retention_cold_days``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..errors import AgentumError
from .http import _AdminHttpClient


@dataclass
class RetentionStatus:
    tenant_id: str
    effective_hot_days: int
    effective_cold_days: int
    hot_event_count: int
    cold_file_count: int
    cold_bytes_on_disk: int
    cold_dir: str
    next_run_at: str

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "RetentionStatus":
        return cls(
            tenant_id=str(raw.get("tenant_id", "")),
            effective_hot_days=int(raw.get("effective_hot_days", 0)),
            effective_cold_days=int(raw.get("effective_cold_days", 0)),
            hot_event_count=int(raw.get("hot_event_count", 0)),
            cold_file_count=int(raw.get("cold_file_count", 0)),
            cold_bytes_on_disk=int(raw.get("cold_bytes_on_disk", 0)),
            cold_dir=str(raw.get("cold_dir", "")),
            next_run_at=str(raw.get("next_run_at", "")),
        )


@dataclass
class RetentionOutcome:
    tenant_id: str
    hot_to_cold_events: int
    hot_to_cold_bytes: int
    hot_to_cold_files: int
    cold_deleted_files: int
    cold_deleted_bytes: int

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "RetentionOutcome":
        return cls(
            tenant_id=str(raw.get("tenant_id", "")),
            hot_to_cold_events=int(raw.get("hot_to_cold_events", 0)),
            hot_to_cold_bytes=int(raw.get("hot_to_cold_bytes", 0)),
            hot_to_cold_files=int(raw.get("hot_to_cold_files", 0)),
            cold_deleted_files=int(raw.get("cold_deleted_files", 0)),
            cold_deleted_bytes=int(raw.get("cold_deleted_bytes", 0)),
        )


@dataclass
class ColdScanResponse:
    tenant_id: str
    from_ts: str
    to_ts: str
    limit: int
    count: int
    events: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "ColdScanResponse":
        return cls(
            tenant_id=str(raw.get("tenant_id", "")),
            from_ts=str(raw.get("from", "")),
            to_ts=str(raw.get("to", "")),
            limit=int(raw.get("limit", 0)),
            count=int(raw.get("count", 0)),
            events=list(raw.get("events", []) or []),
        )


def _fmt_ts(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.isoformat().replace("+00:00", "Z")
    return str(value)


class RetentionApi:
    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def status(self, tenant_id: Optional[str] = None) -> RetentionStatus:
        """Snapshot the hot + cold tier sizes for a tenant.

        Args:
            tenant_id: Cross-tenant read — SuperAdmin only. Omit to target
                the caller's own tenant.
        """
        query: Dict[str, Any] = {}
        if tenant_id:
            query["tenant_id"] = tenant_id
        raw = self._http.get("retention/status", query=query or None)
        return RetentionStatus.from_server(raw if isinstance(raw, dict) else {})

    def run_now(self, tenant_id: Optional[str] = None) -> RetentionOutcome:
        """Trigger a synchronous tiered transition for one tenant. Admin on
        own tenant; SuperAdmin for cross-tenant."""
        query: Dict[str, Any] = {}
        if tenant_id:
            query["tenant_id"] = tenant_id
        path = "retention/run-now"
        if query:
            path = (
                path
                + "?"
                + "&".join(f"{k}={v}" for k, v in query.items())
            )
        raw = self._http.post(path, body={})
        return RetentionOutcome.from_server(raw if isinstance(raw, dict) else {})

    def scan_cold(
        self,
        tenant_id: Optional[str] = None,
        from_ts: Optional[Any] = None,
        to_ts: Optional[Any] = None,
        limit: Optional[int] = None,
    ) -> ColdScanResponse:
        """Decompress cold files in ``[from_ts, to_ts]`` and return matching
        events. Viewer role (own tenant) or SuperAdmin.

        ``from_ts`` / ``to_ts`` accept :class:`datetime.datetime` or ISO 8601
        strings. Defaults: ``to = now``, ``from = to - 365d``.
        """
        query: Dict[str, Any] = {}
        if tenant_id:
            query["tenant_id"] = tenant_id
        if from_ts is not None:
            query["from"] = _fmt_ts(from_ts)
        if to_ts is not None:
            query["to"] = _fmt_ts(to_ts)
        if limit is not None:
            query["limit"] = int(limit)
        raw = self._http.get("audit/cold", query=query or None)
        return ColdScanResponse.from_server(raw if isinstance(raw, dict) else {})
