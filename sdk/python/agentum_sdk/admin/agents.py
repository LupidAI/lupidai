"""
``AgentumAdminClient.agents`` — admin-plane agent lifecycle.

Wraps ``POST /agents``, ``GET /agents``, ``GET /agents/:id``,
``POST /agents/:id/kill``, ``POST /agents/:id/quarantine``, and
``POST /agents/:id/activate`` (used for "restore").

All methods require ``Admin`` role or higher; ``register`` additionally
rejects scoped keys server-side (``routes/agents.rs``).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Union

from ..models import Agent, RegisterAgentResponse
from .http import _AdminHttpClient


class AgentsApi:
    def __init__(self, http: _AdminHttpClient) -> None:
        self._http = http

    def register(
        self,
        name: str,
        owner_email: str,
        purpose: str,
        framework: str = "agentum-python-sdk",
        declared_tools: Optional[Iterable[str]] = None,
        data_classes: Optional[Iterable[str]] = None,
    ) -> RegisterAgentResponse:
        """Register a new agent. Scoped keys are rejected by the server."""
        body: Dict[str, Any] = {
            "name": name,
            "owner_email": owner_email,
            "purpose": purpose,
            "framework": framework,
            "declared_tools": list(declared_tools or []),
            "data_classes": list(data_classes or []),
        }
        d = self._http.post("agents", body=body)
        return RegisterAgentResponse.from_dict(d)

    def list(
        self,
        *,
        status: Optional[str] = None,
        team: Optional[str] = None,
        search: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
    ) -> List[Agent]:
        """List agents. Handles array, ``{agents: [...]}`` and ``{items: [...]}``
        response shapes for forward-compat with future pagination."""
        result = self._http.get(
            "agents",
            query={
                "status": status,
                "team": team,
                "search": search,
                "limit": limit,
                "offset": offset,
            },
        )
        rows = _extract_list(result, "agents")
        return [Agent.from_dict(x) for x in rows]

    def get(self, agent_id: str) -> Agent:
        d = self._http.get(f"agents/{agent_id}")
        return Agent.from_dict(d)

    def kill(self, agent_id: str) -> None:
        """Trigger the kill-switch: revoke credentials, decommission the agent."""
        self._http.post(f"agents/{agent_id}/kill")

    def quarantine(self, agent_id: str) -> None:
        """Block runtime traffic pending investigation."""
        self._http.post(f"agents/{agent_id}/quarantine")

    def restore(self, agent_id: str) -> None:
        """Restore a quarantined agent.

        Maps to ``POST /agents/:id/activate`` server-side — no ``restore``
        route exists.
        """
        self._http.post(f"agents/{agent_id}/activate")


def _extract_list(value: Union[List[Any], Dict[str, Any], None], key: str) -> List[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        items = value.get("items")
        if isinstance(items, list):
            return items
        keyed = value.get(key)
        if isinstance(keyed, list):
            return keyed
    return []
