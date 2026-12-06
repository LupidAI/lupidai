"""
Typed response models for the Agentum Python SDK.

Each model is a plain ``@dataclass`` with a ``from_dict`` classmethod that
silently ignores unknown keys, keeping clients forward-compatible when the
server adds new response fields.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def _from_dict(cls, d: dict):
    """Construct *cls* from *d*, ignoring keys that are not dataclass fields."""
    known = {f.name for f in dataclasses.fields(cls)}
    return cls(**{k: v for k, v in d.items() if k in known})


@dataclass
class Agent:
    """A registered agent record."""

    agent_id: str = ""
    name: str = ""
    status: str = ""
    purpose: str = ""
    framework: str = ""
    public_key_pem: Optional[str] = None
    declared_tools: List[str] = field(default_factory=list)
    data_classes: List[str] = field(default_factory=list)
    tenant_id: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "Agent":
        return _from_dict(cls, d)


@dataclass
class RegisterAgentResponse:
    """Response returned by the ``registerAgent`` endpoint."""

    agent_id: str = ""
    name: str = ""
    status: str = ""
    public_key_pem: Optional[str] = None
    session_jwt: str = ""
    framework: str = ""
    declared_tools: List[str] = field(default_factory=list)
    data_classes: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "RegisterAgentResponse":
        return _from_dict(cls, d)


@dataclass
class Session:
    """A running agent session."""

    session_id: str = ""
    agent_id: str = ""
    jwt: str = ""
    started_at: str = ""
    tenant_id: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "Session":
        return _from_dict(cls, d)


@dataclass
class PolicySimulateResponse:
    """Result of a Cedar policy simulation.

    ``advice`` (Task 1.5.9 / G37) holds every ``@advice("…")`` annotation on
    the policies that contributed to the decision. Framework middleware
    scans this list for ``"require_hitl[:params]"`` entries and auto-escalates
    a Deny via :meth:`AgentumSession.request_approval` instead of returning 403.
    Empty or absent ⇒ no HITL escalation.
    """

    outcome: str = ""
    rule_id: Optional[str] = None
    reason: Optional[str] = None
    advice: List[str] = field(default_factory=list)
    #: Task 2.1.8 (G41) — ``True`` when the decision was produced by
    #: evaluating an inline ``policy_source`` supplied via
    #: :meth:`AgentumAdminClient.policies.simulate_with_source`. Absent
    #: (``None``) on the deployed-policy path so pre-2.1.8 callers see no
    #: wire change.
    compiled: Optional[bool] = None

    @classmethod
    def from_dict(cls, d: dict) -> "PolicySimulateResponse":
        return _from_dict(cls, d)


@dataclass
class HitlAdvice:
    """Parsed ``require_hitl[:params]`` directive (Task 1.5.9 / G37).

    Returned by :func:`parse_hitl_advice`; used by framework middleware to
    decide whether a Deny should escalate to HITL and with what parameters.
    """

    required_approvals: Optional[int] = None
    timeout_seconds: Optional[int] = None


def parse_hitl_advice(advice: Optional[List[str]]) -> Optional[HitlAdvice]:
    """Extract the first ``require_hitl[:params]`` directive from an advice
    list. Returns ``None`` when no entry starts with ``require_hitl``.

    Accepts both the bare ``"require_hitl"`` form and the parameterised
    ``"require_hitl:approvals=N,timeout=S"`` form.
    """
    if not advice:
        return None
    for raw in advice:
        if raw == "require_hitl":
            return HitlAdvice()
        prefix = "require_hitl:"
        if not raw.startswith(prefix):
            continue
        rest = raw[len(prefix):]
        out = HitlAdvice()
        for pair in rest.split(","):
            if "=" not in pair:
                continue
            k, _, v = pair.partition("=")
            k = k.strip()
            v = v.strip()
            try:
                if k == "approvals":
                    n = int(v)
                    if n > 0:
                        out.required_approvals = n
                elif k == "timeout":
                    n = int(v)
                    if n > 0:
                        out.timeout_seconds = n
            except ValueError:
                continue
        return out
    return None


@dataclass
class AuditEvent:
    """A single audit log entry.

    The backend stores the structured event body under ``detail``
    (an arbitrary JSON object). Legacy ``details`` (string) payloads are
    remapped transparently in :meth:`from_dict` with a DeprecationWarning.
    """

    event_type: str = ""
    agent_id: str = ""
    session_id: str = ""
    detail: Optional[Dict[str, Any]] = None
    outcome: str = ""
    timestamp: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "AuditEvent":
        if "details" in d and "detail" not in d:
            import warnings as _w
            _w.warn(
                "AuditEvent: 'details' field is deprecated; the backend now "
                "returns 'detail' (structured object). Remapping transparently.",
                DeprecationWarning,
                stacklevel=2,
            )
            d = dict(d)
            legacy = d.pop("details")
            # Accept either a dict or a string; strings become {"message": s}
            if isinstance(legacy, dict):
                d["detail"] = legacy
            elif legacy in (None, ""):
                d["detail"] = None
            else:
                d["detail"] = {"message": str(legacy)}
        return _from_dict(cls, d)


@dataclass
class Alert:
    """A platform-generated security or compliance alert."""

    alert_id: str = ""
    level: str = ""
    message: str = ""
    acked: bool = False
    acked_by: Optional[str] = None
    timestamp: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Alert":
        return _from_dict(cls, d)


@dataclass
class CredentialLease:
    """A short-lived vault credential lease."""

    lease_id: str = ""
    value: str = ""
    expires_at: str = ""
    agent_id: str = ""
    service_name: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "CredentialLease":
        return _from_dict(cls, d)


@dataclass
class ShadowAgent:
    """An unregistered (shadow) agent detected by the platform."""

    shadow_id: str = ""
    agent_id: str = ""
    name: str = ""
    status: str = ""
    detected_at: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "ShadowAgent":
        return _from_dict(cls, d)


@dataclass
class McpServer:
    """A registered MCP (Model Context Protocol) server."""

    server_id: str = ""
    name: str = ""
    url: str = ""
    status: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "McpServer":
        return _from_dict(cls, d)


@dataclass
class McpSession:
    """An active MCP session."""

    session_id: str = ""
    server_id: str = ""
    agent_id: str = ""
    started_at: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "McpSession":
        return _from_dict(cls, d)


@dataclass
class HitlRequest:
    """A human-in-the-loop approval request."""

    request_id: str = ""
    status: str = ""
    agent_id: str = ""
    action: str = ""
    reason: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "HitlRequest":
        return _from_dict(cls, d)


@dataclass
class DelegationResponse:
    """Response from delegation issue or verify endpoints."""

    token: str = ""
    agent_id: str = ""
    delegate_id: str = ""
    scope: str = ""
    valid: Optional[bool] = None
    claims: Optional[Dict[str, Any]] = None

    @classmethod
    def from_dict(cls, d: dict) -> "DelegationResponse":
        return _from_dict(cls, d)


@dataclass
class HealthResponse:
    """API health status."""

    status: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "HealthResponse":
        return _from_dict(cls, d)


@dataclass
class Policy:
    """A Cedar policy entry."""

    policy_id: str = ""
    effect: str = ""
    principal: str = ""
    action: str = ""
    resource: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        return _from_dict(cls, d)


@dataclass
class ComplianceReport:
    """A compliance report entry for a single agent."""

    agent_id: str = ""
    compliant: bool = False
    issues: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "ComplianceReport":
        return _from_dict(cls, d)


# ── Policy proposals (Sprint 2.1.5) ────────────────────────────────────────


@dataclass
class PolicyProposal:
    """A pending/approved/rejected/withdrawn Cedar policy proposal.

    Wire shape mirrors ``routes/policy_proposals.rs::ProposalRecord`` —
    exactly one of :attr:`cedar_source` / :attr:`declarative_spec` is
    populated, never both.
    """

    proposal_id: str = ""
    tenant_id: str = ""
    agent_id: str = ""
    proposed_by: str = ""
    proposed_at: str = ""
    cedar_source: Optional[str] = None
    declarative_spec: Optional[Dict[str, Any]] = None
    status: str = ""
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[str] = None
    reviewer_note: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "PolicyProposal":
        return _from_dict(cls, d)


@dataclass
class CreateProposalResponse:
    """Response returned by ``POST /policies/proposals``.

    Includes a convenience ``author_mode`` (``"manual"`` / ``"declarative"``)
    top-level field so dashboards can render the right preview without
    sniffing the payload columns.
    """

    proposal_id: str = ""
    tenant_id: str = ""
    agent_id: str = ""
    proposed_by: str = ""
    proposed_at: str = ""
    status: str = ""
    author_mode: str = ""
    reviewer_note: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "CreateProposalResponse":
        return _from_dict(cls, d)


@dataclass
class ApproveProposalResponse:
    """Response returned by ``POST /policies/proposals/:id/approve``."""

    proposal_id: str = ""
    status: str = ""
    reviewed_by: str = ""
    reviewed_at: str = ""
    applied_path: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "ApproveProposalResponse":
        return _from_dict(cls, d)


@dataclass
class RejectProposalResponse:
    """Response returned by ``POST /policies/proposals/:id/reject``."""

    proposal_id: str = ""
    status: str = ""
    reviewed_by: str = ""
    reviewed_at: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "RejectProposalResponse":
        return _from_dict(cls, d)


@dataclass
class WithdrawProposalResponse:
    """Response returned by ``POST /policies/proposals/:id/withdraw``."""

    proposal_id: str = ""
    status: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "WithdrawProposalResponse":
        return _from_dict(cls, d)


@dataclass
class ListProposalsResponse:
    """Response returned by ``GET /policies/proposals``."""

    proposals: List[PolicyProposal] = field(default_factory=list)
    total: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "ListProposalsResponse":
        items = d.get("proposals") or []
        return cls(
            proposals=[PolicyProposal.from_dict(x) for x in items],
            total=int(d.get("total", len(items))),
        )
