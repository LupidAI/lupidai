"""
``AgentumAdminClient.policies`` — Cedar policy management.

Wraps ``GET /policies/:agent_id``, ``PUT /policies/:agent_id``,
``POST /policies/reload``, and ``POST /policies/declarative/:agent_id``.

**Known gap:** the plan lists a ``delete(agent_id)`` method but no
``DELETE /policies/:agent_id`` route exists in the server today
(``crates/agentum-api/src/routes/policies.rs``). The method is kept on
the surface for forward-compat and raises ``AgentumError``. Mirrors the
TS SDK's identical stub.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from ..errors import AgentumError
from ..models import (
    ApproveProposalResponse,
    CreateProposalResponse,
    ListProposalsResponse,
    PolicyProposal,
    PolicySimulateResponse,
    RejectProposalResponse,
    WithdrawProposalResponse,
)
from .http import _AdminHttpClient
from .models import AgentPolicyRecord, ApplyDeclarativeResponse, OpenApiImportResponse
from .policy_builder import PolicyBuilder


class PoliciesApi:
    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def put(self, agent_id: str, cedar_source: str) -> None:
        """Replace the Cedar policy for *agent_id*.

        Server body shape: ``{"policy": <cedar_source>}``.
        """
        self._http.put(f"policies/{agent_id}", body={"policy": cedar_source})

    def get(self, agent_id: str) -> AgentPolicyRecord:
        """Fetch the Cedar policy. Returns a ``AgentPolicyRecord`` whose
        ``source`` may be ``None`` when no policy has been written."""
        d = self._http.get(f"policies/{agent_id}")
        if not isinstance(d, dict):
            return AgentPolicyRecord()
        return AgentPolicyRecord.from_server(d)

    def delete(self, agent_id: str) -> None:
        """Delete the Cedar policy for *agent_id*.

        **Not implemented server-side yet** — surface kept for forward-compat;
        mirrors ``AgentumAdminClient`` in the TS SDK.
        """
        raise AgentumError(
            "AgentumAdminClient.policies.delete() is not implemented — "
            "the server does not expose DELETE /policies/:agent_id yet",
        )

    def apply_declarative(
        self, agent_id: str, spec: Mapping[str, Any]
    ) -> ApplyDeclarativeResponse:
        """Compile a declarative policy spec to Cedar and apply it atomically.

        *spec* must be the wire shape ``{"agent_id": ..., "rules": [...]}``.
        The server compiles DSL → Cedar, validates with Cedar's parser, writes
        to disk, hot-reloads, and emits a ``PolicyUpdated`` audit event — all
        in a single request. Raises :class:`AgentumError` on DSL/Cedar parse
        failure (HTTP 400) or :class:`AgentumPermissionError` on role/scope
        mismatch (HTTP 403).

        The spec's ``agent_id`` must equal the path *agent_id*; the SDK
        rejects mismatches client-side so the server's 400 path stays clean.

        Prefer :meth:`builder` for an ergonomic chainable surface; this
        method exists for GitOps flows that load the spec from a file.
        """
        if not isinstance(spec, Mapping):
            raise AgentumError(
                "apply_declarative(spec) expects a dict-like spec with "
                "'agent_id' and 'rules' keys",
            )
        spec_agent_id = spec.get("agent_id")
        if spec_agent_id != agent_id:
            raise AgentumError(
                f"spec['agent_id']={spec_agent_id!r} does not match "
                f"path agent_id={agent_id!r}",
            )
        # Coerce Mapping → plain dict so _AdminHttpClient can json-encode it.
        body: Dict[str, Any] = dict(spec)
        d = self._http.post(f"policies/declarative/{agent_id}", body=body)
        if not isinstance(d, dict):
            return ApplyDeclarativeResponse()
        return ApplyDeclarativeResponse.from_server(d)

    def builder(self, agent_id: str) -> PolicyBuilder:
        """Start a chainable :class:`PolicyBuilder` for *agent_id*.

        Use ``.permit_http()`` / ``.forbid_http()`` / ``.permit_mcp()`` /
        ``.forbid_mcp()`` to stage rules, then ``.apply()`` to compile
        server-side, or ``.build()`` to inspect the wire spec.
        """
        return PolicyBuilder(self._http, agent_id)

    def reload(self) -> None:
        """Reload all on-disk Cedar policies and invalidate the decision cache."""
        self._http.post("policies/reload")

    def import_from_openapi(
        self,
        *,
        agent_id: str,
        spec: Optional[str] = None,
        spec_url: Optional[str] = None,
        default_effect: str = "permit",
        host_override: Optional[str] = None,
        overrides: Optional[List[Mapping[str, Any]]] = None,
        dry_run: bool = True,
    ) -> OpenApiImportResponse:
        """Generate Cedar rules from an OpenAPI 3.x / Swagger 2.0 spec (Task 1.6.12).

        Provide exactly one of ``spec`` (inline string) or ``spec_url`` (server
        fetch, SSRF-protected: loopback / localhost / cloud-metadata IPs are
        refused, body capped at 2 MiB, 10 s timeout). The server groups paths
        sharing a two-segment prefix and applies ``overrides`` after
        generation (first match wins).

        ``overrides`` entries accept keys ``path_pattern`` (or camelCase
        ``pathPattern``), ``effect`` (``"permit"``/``"forbid"``), and
        optional ``method`` (verb or ``"*"``).

        Defaults to ``dry_run=True`` — set ``False`` to persist in the same
        call (compile + write + reload + audit in one round-trip).
        """
        if bool(spec) == bool(spec_url):
            raise AgentumError(
                "import_from_openapi: supply exactly one of `spec` or `spec_url`"
            )
        body: Dict[str, Any] = {
            "agent_id": agent_id,
            "default_effect": default_effect,
            "dry_run": dry_run,
        }
        if spec is not None:
            body["spec"] = spec
        if spec_url is not None:
            body["spec_url"] = spec_url
        if host_override is not None:
            body["host_override"] = host_override
        if overrides:
            body["overrides"] = [
                _normalise_override(idx, ov) for idx, ov in enumerate(overrides)
            ]
        d = self._http.post("policies/import-openapi", body=body)
        if not isinstance(d, dict):
            return OpenApiImportResponse()
        return OpenApiImportResponse.from_server(d)


    def simulate_with_source(
        self,
        agent_id: str,
        cedar_source: str,
        *,
        action: str,
        resource: str,
        context: Optional[Mapping[str, Any]] = None,
        user: Optional[Mapping[str, Any]] = None,
    ) -> PolicySimulateResponse:
        """Dry-run a proposed Cedar policy without deploying it (Task 2.1.8 / G41).

        CI pipelines call this in their PR-review step: pass the proposed
        Cedar source (or ``compiled_cedar`` output from
        :meth:`apply_declarative` / :class:`PolicyBuilder`) and assert the
        expected decision before merging.

        The server parses the source, evaluates the request against it,
        and returns the decision — **nothing is written to disk** and no
        hot reload is triggered. Requires ``Admin`` role.

        :param agent_id: Agent UUID the inline policy belongs to. Used as
            the Cedar ``principal`` for evaluation.
        :param cedar_source: Raw Cedar text OR ``compiled_cedar`` output
            from the declarative DSL. Both are accepted.
        :param action: Cedar action to evaluate (e.g. ``"http.get"``).
        :param resource: Cedar resource to evaluate (e.g. ``"api.example.com"``).
        :param context: Optional Cedar context dict (e.g. ``{"path": "/api/orders/42"}``).
        :param user: Optional ``{"id", "email", "trust", "attributes"}``
            binding mirroring ``context.user`` at runtime.
        """
        if not isinstance(agent_id, str) or not agent_id:
            raise AgentumError("simulate_with_source: agent_id is required")
        if not isinstance(cedar_source, str) or not cedar_source.strip():
            raise AgentumError(
                "simulate_with_source: cedar_source must be a non-empty string"
            )
        body: Dict[str, Any] = {
            "agent_id": agent_id,
            "action": action,
            "resource": resource,
            "policy_source": cedar_source,
        }
        if context is not None:
            body["context"] = dict(context)
        if user is not None:
            body["user"] = dict(user)
        d = self._http.post("policies/simulate", body=body)
        if not isinstance(d, dict):
            return PolicySimulateResponse()
        return PolicySimulateResponse.from_dict(d)


    # ── Policy proposals (Sprint 2.1.5) ────────────────────────────────────

    def propose_proposal(
        self,
        agent_id: str,
        *,
        cedar_source: Optional[str] = None,
        declarative_spec: Optional[Mapping[str, Any]] = None,
        note: Optional[str] = None,
    ) -> CreateProposalResponse:
        """Create a pending policy proposal. Admins can propose; the
        server also accepts Operator+ callers (the runtime SDK uses the
        same route via :meth:`AgentumClient.propose_policy`).

        Exactly one of *cedar_source* or *declarative_spec* must be set;
        mismatches are rejected client-side with :class:`AgentumError`.
        """
        has_cedar = isinstance(cedar_source, str) and cedar_source.strip() != ""
        has_spec = declarative_spec is not None
        if has_cedar == has_spec:
            raise AgentumError(
                "propose_proposal: supply exactly one of cedar_source or declarative_spec"
            )
        body: Dict[str, Any] = {"agent_id": agent_id}
        if has_cedar:
            body["cedar_source"] = cedar_source
        if has_spec:
            body["declarative_spec"] = dict(declarative_spec)  # type: ignore[arg-type]
        if note is not None:
            body["note"] = note
        d = self._http.post("policies/proposals", body=body)
        if not isinstance(d, dict):
            return CreateProposalResponse()
        return CreateProposalResponse.from_dict(d)

    def list_proposals(
        self,
        *,
        status: Optional[str] = None,
        agent_id: Optional[str] = None,
    ) -> ListProposalsResponse:
        """List policy proposals visible to the caller.

        Tenant-scoped unless the caller is SuperAdmin; scoped-agent keys
        are further narrowed to their bound agent. Operator+ role.
        """
        params: Dict[str, Any] = {}
        if status is not None:
            params["status"] = status
        if agent_id is not None:
            params["agent_id"] = agent_id
        d = self._http.get("policies/proposals", query=params or None)
        if not isinstance(d, dict):
            return ListProposalsResponse()
        return ListProposalsResponse.from_dict(d)

    def get_proposal(self, proposal_id: str) -> PolicyProposal:
        """Fetch a single proposal by id. 404 for cross-tenant / out-of-scope rows."""
        d = self._http.get(f"policies/proposals/{proposal_id}")
        if not isinstance(d, dict):
            return PolicyProposal()
        return PolicyProposal.from_dict(d)

    def approve_proposal(
        self,
        proposal_id: str,
        *,
        reviewer_note: Optional[str] = None,
    ) -> ApproveProposalResponse:
        """Approve a pending proposal. Writes compiled Cedar, reloads the
        policy engine, and transitions the proposal to ``approved``.

        Anti-self-approval is enforced server-side (proposer's email must
        not equal the caller's) — raises :class:`AgentumPermissionError`
        on violation. Requires Admin role.
        """
        body: Dict[str, Any] = {}
        if reviewer_note is not None:
            body["reviewer_note"] = reviewer_note
        d = self._http.post(f"policies/proposals/{proposal_id}/approve", body=body)
        if not isinstance(d, dict):
            return ApproveProposalResponse()
        return ApproveProposalResponse.from_dict(d)

    def reject_proposal(
        self,
        proposal_id: str,
        *,
        reviewer_note: Optional[str] = None,
    ) -> RejectProposalResponse:
        """Reject a pending proposal. Does NOT write to disk. Admin role."""
        body: Dict[str, Any] = {}
        if reviewer_note is not None:
            body["reviewer_note"] = reviewer_note
        d = self._http.post(f"policies/proposals/{proposal_id}/reject", body=body)
        if not isinstance(d, dict):
            return RejectProposalResponse()
        return RejectProposalResponse.from_dict(d)

    def withdraw_proposal(self, proposal_id: str) -> WithdrawProposalResponse:
        """Withdraw a proposal. Only the original proposer may withdraw."""
        d = self._http.post(f"policies/proposals/{proposal_id}/withdraw", body={})
        if not isinstance(d, dict):
            return WithdrawProposalResponse()
        return WithdrawProposalResponse.from_dict(d)


def _normalise_override(idx: int, ov: Mapping[str, Any]) -> Dict[str, Any]:
    """Accept either snake_case or camelCase override entries and emit the
    wire shape the server expects."""
    pattern = ov.get("path_pattern")
    if pattern is None:
        pattern = ov.get("pathPattern")
    if not isinstance(pattern, str) or not pattern.strip():
        raise AgentumError(
            f"import_from_openapi: overrides[{idx}].path_pattern must be a non-empty string"
        )
    effect = ov.get("effect")
    if effect not in ("permit", "forbid"):
        raise AgentumError(
            f"import_from_openapi: overrides[{idx}].effect must be 'permit' or 'forbid'"
        )
    wire: Dict[str, Any] = {"path_pattern": pattern, "effect": effect}
    method = ov.get("method")
    if method is not None:
        wire["method"] = method
    return wire
