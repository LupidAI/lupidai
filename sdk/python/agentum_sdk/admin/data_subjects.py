"""
``AgentumAdminClient.data_subjects`` — GDPR Article 15 (right of access) /
Article 20 (data portability) export (Sprint 2.5.3.2). Wraps
``POST /data-subjects/export``.

The call returns everything Agentum holds about a named ``user`` or
``agent`` subject as a JSON bundle: audit events, sessions, HITL
requests. The subject's plaintext identifier is never stored on the
resulting audit trail — only its HMAC — so exporting does not
re-introduce PII for the person exercising their right of access.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional

from ..errors import AgentumError
from .http import _AdminHttpClient


SubjectType = Literal["user", "agent"]


@dataclass
class DataSubjectSession:
    session_id: str
    agent_id: str
    source_ip: Optional[str]
    started_at: str
    ended_at: Optional[str]
    status: str

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "DataSubjectSession":
        sip = raw.get("source_ip") or None
        ended = raw.get("ended_at") or None
        return cls(
            session_id=str(raw.get("session_id", "")),
            agent_id=str(raw.get("agent_id", "")),
            source_ip=sip,
            started_at=str(raw.get("started_at", "")),
            ended_at=ended,
            status=str(raw.get("status", "")),
        )


@dataclass
class DataSubjectHitlRequest:
    request_id: str
    agent_id: str
    session_id: Optional[str]
    tool: str
    resource: Optional[str]
    reason: Optional[str]
    requested_at: str
    timeout_at: str
    status: str
    decided_by: Optional[str]
    decided_at: Optional[str]
    comment: Optional[str]

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "DataSubjectHitlRequest":
        return cls(
            request_id=str(raw.get("request_id", "")),
            agent_id=str(raw.get("agent_id", "")),
            session_id=raw.get("session_id") or None,
            tool=str(raw.get("tool", "")),
            resource=raw.get("resource") or None,
            reason=raw.get("reason") or None,
            requested_at=str(raw.get("requested_at", "")),
            timeout_at=str(raw.get("timeout_at", "")),
            status=str(raw.get("status", "")),
            decided_by=raw.get("decided_by") or None,
            decided_at=raw.get("decided_at") or None,
            comment=raw.get("comment") or None,
        )


@dataclass
class DataSubjectExportResponse:
    subject_type: SubjectType
    subject_hmac: str
    tenant_id: str
    exported_at: str
    audit_events: List[Dict[str, Any]] = field(default_factory=list)
    sessions: List[DataSubjectSession] = field(default_factory=list)
    hitl_requests: List[DataSubjectHitlRequest] = field(default_factory=list)

    @classmethod
    def from_server(cls, raw: Dict[str, Any]) -> "DataSubjectExportResponse":
        stype_raw = str(raw.get("subject_type", "user"))
        stype: SubjectType = "agent" if stype_raw == "agent" else "user"
        return cls(
            subject_type=stype,
            subject_hmac=str(raw.get("subject_hmac", "")),
            tenant_id=str(raw.get("tenant_id", "")),
            exported_at=str(raw.get("exported_at", "")),
            audit_events=list(raw.get("audit_events", []) or []),
            sessions=[
                DataSubjectSession.from_server(s)
                for s in (raw.get("sessions") or [])
            ],
            hitl_requests=[
                DataSubjectHitlRequest.from_server(h)
                for h in (raw.get("hitl_requests") or [])
            ],
        )


class DataSubjectsApi:
    """Wrapper around ``POST /data-subjects/export``."""

    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def export(
        self,
        *,
        subject_type: SubjectType,
        subject_id: str,
        tenant_id: Optional[str] = None,
    ) -> DataSubjectExportResponse:
        """Export all data Agentum holds about a subject.

        Args:
            subject_type: ``"user"`` or ``"agent"``.
            subject_id:   Email (for user) or agent UUID (for agent).
            tenant_id:    SuperAdmin only — cross-tenant export.
                          Omit for own-tenant.

        Raises:
            AgentumError:            on empty ``subject_id`` (client-side).
            AgentumPermissionError:  non-Admin callers, or Admin callers
                                     targeting a different tenant.
        """
        if subject_type not in ("user", "agent"):
            raise AgentumError(
                f"subject_type must be 'user' or 'agent', got {subject_type!r}"
            )
        if not subject_id or not subject_id.strip():
            raise AgentumError("subject_id is required")

        body: Dict[str, Any] = {
            "subject_type": subject_type,
            "subject_id": subject_id,
        }
        if tenant_id is not None:
            body["tenant_id"] = tenant_id

        raw = self._http.post("data-subjects/export", body=body)
        return DataSubjectExportResponse.from_server(
            raw if isinstance(raw, dict) else {}
        )
