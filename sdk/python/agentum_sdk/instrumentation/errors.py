"""Errors raised by the auto-monkeypatch governance layer."""

from __future__ import annotations

from typing import Any, List, Optional

from ..errors import AgentumError


class AgentumDenyError(AgentumError):
    """Raised in ``strict_mode`` when Cedar denies a tool call.

    Attributes:
        denials: A list of ``{"tool", "reason", "rule_id"}`` dicts — one
                 per denied call in the same request.
    """

    def __init__(self, message: str, *, denials: Optional[List[Any]] = None) -> None:
        super().__init__(message)
        self.denials = denials or []
