"""
Declarative policy DSL helpers for the Python admin SDK.

``PolicyBuilder`` provides a chainable API that compiles to the wire-shape
``DeclarativePolicySpec`` consumed by ``POST /policies/declarative/:agent_id``.

Wire shape (mirrors ``crates/agentum-policy-dsl``):

- Rules are internally-tagged: ``{"kind": "http", ...}`` or
  ``{"kind": "mcp_tool", ...}``.
- ``when_user`` is internally-tagged: ``{"kind": "email_like", "pattern": ...}``,
  ``{"kind": "attribute_equals", "key": ..., "value": ...}``, or
  ``{"kind": "trust_equals", "trust": "trusted"|"verified"|"service"}``.
- HTTP methods are uppercase strings (``"GET"``, ``"POST"``, etc.).
- Host is lower-cased server-side; submit in any case.

Example
-------
.. code-block:: python

    result = admin.policies.builder("agent_abc") \\
        .permit_http(method="GET",    host="api.example.com", path_like="/orders/*") \\
        .forbid_http(method="DELETE", host="api.example.com") \\
        .permit_mcp(
            server="jira",
            tool="create_issue",
            when_user={"attribute_equals": {"key": "role", "value": "admin"}},
        ) \\
        .apply()
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Mapping, Optional, Union

from .http import _AdminHttpClient
from .models import ApplyDeclarativeResponse

# Accepted `when_user` input shapes. Externally-tagged dicts (key is the
# discriminant) OR wire-shape dicts (with ``kind``) — either goes through.
WhenUserInput = Mapping[str, Any]

# Accepted ``when_context`` input shapes (Task 1.4.8 — G38). Externally-tagged
# dicts (``{"field_equals": {...}}``) or wire-shape dicts (``{"kind":
# "field_equals", ...}``). Numeric variants take an integer — Cedar has no
# float type.
WhenContextInput = Mapping[str, Any]

# Accepted method strings on the wire. The bare wildcard ``"*"`` (Task
# 1.4.6 — G30) is the HTTP-family wildcard; the server expands it to
# ``action in [http.get, ..., http.patch]`` in a single compiled rule.
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "*"})
_TRUST_VALUES = frozenset({"trusted", "verified", "service"})

# Accepted ``allow`` / ``deny`` shapes for a role section.  ``"*"`` is the
# god-mode wildcard (expands to a single ``AllActions`` rule); ``list[str]``
# is a per-pattern list.
RolePatternList = Union[str, List[str]]  # noqa: UP007 — explicit for docs


def _normalise_when_user(uc: WhenUserInput) -> Dict[str, Any]:
    """Convert the ergonomic externally-tagged dict to the wire shape.

    Accepts either the wire shape ({"kind": "email_like", ...}) or the
    ergonomic shape ({"email_like": "..."} / {"attribute_equals": {...}} /
    {"trust_equals": "verified"}).
    """
    if not isinstance(uc, Mapping):
        raise ValueError(f"when_user must be a mapping, got {type(uc).__name__}")

    # Already wire-shape.
    if "kind" in uc:
        return dict(uc)

    if "email_like" in uc:
        pattern = uc["email_like"]
        if not isinstance(pattern, str):
            raise ValueError("email_like must be a string pattern")
        return {"kind": "email_like", "pattern": pattern}

    if "attribute_equals" in uc:
        ae = uc["attribute_equals"]
        if not isinstance(ae, Mapping) or "key" not in ae or "value" not in ae:
            raise ValueError("attribute_equals must be {'key': ..., 'value': ...}")
        return {
            "kind": "attribute_equals",
            "key": ae["key"],
            "value": ae["value"],
        }

    if "trust_equals" in uc:
        trust = uc["trust_equals"]
        if trust not in _TRUST_VALUES:
            raise ValueError(
                f"trust_equals must be one of {sorted(_TRUST_VALUES)}, got {trust!r}"
            )
        return {"kind": "trust_equals", "trust": trust}

    raise ValueError(
        "when_user must be one of {email_like, attribute_equals, trust_equals}; "
        f"got keys={list(uc.keys())}"
    )


def _normalise_when_context(cc: WhenContextInput) -> Dict[str, Any]:
    """Convert the ergonomic externally-tagged dict to the wire shape for
    :class:`DeclarativeContextCondition`.

    Accepts either the wire shape (``{"kind": "field_equals", ...}``) or the
    ergonomic shape (``{"field_equals": {"field": "claim_type", "value":
    "life"}}``). Numeric variants (`field_greater_than` / `field_less_than`)
    require integer values — Cedar's only numeric type is ``Long``.
    """
    if not isinstance(cc, Mapping):
        raise ValueError(
            f"when_context must be a mapping, got {type(cc).__name__}"
        )

    if "kind" in cc:
        return dict(cc)

    for key, wire_kind, value_is_int in (
        ("field_equals", "field_equals", False),
        ("field_not_equals", "field_not_equals", False),
        ("field_greater_than", "field_greater_than", True),
        ("field_less_than", "field_less_than", True),
    ):
        if key not in cc:
            continue
        body = cc[key]
        if not isinstance(body, Mapping) or "field" not in body or "value" not in body:
            raise ValueError(
                f"{key} must be {{'field': ..., 'value': ...}}, got {body!r}"
            )
        field = body["field"]
        value = body["value"]
        if not isinstance(field, str) or not field.strip():
            raise ValueError(f"{key}.field must be a non-empty string")
        if value_is_int:
            # `bool` is a subclass of `int` in Python, so `isinstance(True, int)`
            # returns True — explicitly reject bools to avoid `value: True`
            # slipping through as `value: 1` (surprising silent coercion).
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(
                    f"{key}.value must be an integer (Cedar Long); got {type(value).__name__}"
                )
        else:
            if not isinstance(value, str):
                raise ValueError(f"{key}.value must be a string; got {type(value).__name__}")
        return {"kind": wire_kind, "field": field, "value": value}

    raise ValueError(
        "when_context must be one of {field_equals, field_not_equals, "
        "field_greater_than, field_less_than}; "
        f"got keys={list(cc.keys())}"
    )


class PolicyBuilder:
    """Chainable builder for :class:`DeclarativePolicySpec`."""

    def __init__(self, http: _AdminHttpClient, agent_id: str) -> None:
        if not agent_id:
            raise ValueError("PolicyBuilder requires a non-empty agent_id")
        self._http = http
        self._agent_id = agent_id
        self._rules: List[Dict[str, Any]] = []
        # Role shortcut state (Task 1.4.6 — G31). Kept as a dict so
        # re-declaring the same role name replaces, matching TS/Rust.
        self._roles: Dict[str, Dict[str, Any]] = {}
        self._user_role_field: Optional[str] = None

    # ── rule staging ───────────────────────────────────────────────────────

    def permit_http(
        self,
        *,
        method: str,
        host: str,
        path_like: Optional[str] = None,
        when_user: Optional[WhenUserInput] = None,
        when_context: Optional[WhenContextInput] = None,
    ) -> "PolicyBuilder":
        """Add a ``permit`` HTTP rule."""
        self._rules.append(
            self._http_rule(True, method, host, path_like, when_user, when_context, False, None)
        )
        return self

    def forbid_http(
        self,
        *,
        method: str,
        host: str,
        path_like: Optional[str] = None,
        when_user: Optional[WhenUserInput] = None,
        when_context: Optional[WhenContextInput] = None,
        require_approval: bool = False,
        approval_config: Optional[Dict[str, int]] = None,
    ) -> "PolicyBuilder":
        """Add a ``forbid`` HTTP rule.

        Task 1.5.9 (G37): pass ``require_approval=True`` to have middleware
        auto-escalate this rule's Deny to a HITL approval request instead of
        responding 403. ``approval_config`` accepts
        ``{"required_approvals": N, "timeout_seconds": S}`` — both optional.
        """
        self._validate_hitl(True, require_approval, approval_config, "forbid_http is a permit? no")
        self._rules.append(
            self._http_rule(
                False,
                method,
                host,
                path_like,
                when_user,
                when_context,
                require_approval,
                approval_config,
            )
        )
        return self

    def permit_mcp(
        self,
        *,
        tool: str,
        server: Optional[str] = None,
        when_user: Optional[WhenUserInput] = None,
        when_context: Optional[WhenContextInput] = None,
    ) -> "PolicyBuilder":
        """Add a ``permit`` MCP tool rule.

        ``server`` is optional — omit (or pass ``None`` / ``""``) to match
        ANY registered MCP server (Task 1.4.4 — G23). When provided, the
        compiled Cedar gates on ``context.mcp_server_name``.
        """
        self._rules.append(
            self._mcp_rule(True, server, tool, when_user, when_context, False, None)
        )
        return self

    def forbid_mcp(
        self,
        *,
        tool: str,
        server: Optional[str] = None,
        when_user: Optional[WhenUserInput] = None,
        when_context: Optional[WhenContextInput] = None,
        require_approval: bool = False,
        approval_config: Optional[Dict[str, int]] = None,
    ) -> "PolicyBuilder":
        """Add a ``forbid`` MCP tool rule.

        ``server`` is optional — omit (or pass ``None`` / ``""``) to
        forbid the tool on EVERY registered MCP server (Task 1.4.4 — G23).

        Task 1.5.9 (G37): see :meth:`forbid_http` for ``require_approval``
        and ``approval_config`` semantics.
        """
        self._validate_hitl(True, require_approval, approval_config, "forbid_mcp is a permit? no")
        self._rules.append(
            self._mcp_rule(
                False,
                server,
                tool,
                when_user,
                when_context,
                require_approval,
                approval_config,
            )
        )
        return self

    def permit_any(
        self,
        *,
        when_user: Optional[WhenUserInput] = None,
        when_context: Optional[WhenContextInput] = None,
    ) -> "PolicyBuilder":
        """Stage a ``permit`` god-mode rule (Task 1.4.6 — G30).

        Matches any action against any resource. Pair with a ``when_user``
        guard unless you truly intend unconditional permit.
        """
        self._rules.append(
            self._all_actions_rule(True, when_user, when_context, False, None)
        )
        return self

    def forbid_any(
        self,
        *,
        when_user: Optional[WhenUserInput] = None,
        when_context: Optional[WhenContextInput] = None,
        require_approval: bool = False,
        approval_config: Optional[Dict[str, int]] = None,
    ) -> "PolicyBuilder":
        """Stage a ``forbid`` god-mode rule (Task 1.4.6 — G30).

        Task 1.5.9 (G37): see :meth:`forbid_http` for ``require_approval``
        and ``approval_config`` semantics.
        """
        self._validate_hitl(True, require_approval, approval_config, "forbid_any is a permit? no")
        self._rules.append(
            self._all_actions_rule(False, when_user, when_context, require_approval, approval_config)
        )
        return self

    def role(
        self,
        name: str,
        *,
        allow: Optional[RolePatternList] = None,
        deny: Optional[RolePatternList] = None,
    ) -> "PolicyBuilder":
        """Declare an RBAC role (Task 1.4.6 — G31).

        The server expands the role into concrete rules with an injected
        ``when_user`` attribute-equals guard on the caller's role attribute
        (see :meth:`user_role_field`, default ``"role"``).

        Either ``allow`` or ``deny`` may be the string ``"*"`` (expands to a
        single ``AllActions`` rule) or a list of ``<action>:<target>``
        pattern strings.  See :data:`RolePatternList` for the grammar.

        Re-declaring the same ``name`` replaces the previous definition —
        consistent with Python dict semantics and the TS/Rust wire shape.
        """
        if not name or not name.strip():
            raise ValueError("role name must be non-empty")
        entry: Dict[str, Any] = {}
        if allow is not None:
            entry["allow"] = _validate_role_pattern_list(allow, "allow")
        if deny is not None:
            entry["deny"] = _validate_role_pattern_list(deny, "deny")
        self._roles[name] = entry
        return self

    def user_role_field(self, field: str) -> "PolicyBuilder":
        """Override the attribute key on ``context.user.attributes`` that
        holds the caller's role string.  Defaults to ``"role"`` server-side
        when not set.
        """
        if not field or not field.strip():
            raise ValueError("user_role_field must be non-empty")
        self._user_role_field = field
        return self

    # ── inspection / apply ─────────────────────────────────────────────────

    def build(self) -> Dict[str, Any]:
        """Return the wire-shape ``DeclarativePolicySpec`` dict.

        Mutations on the returned dict do not affect the builder's internal
        state — rules and roles are deep-copied.
        """
        spec: Dict[str, Any] = {
            "agent_id": self._agent_id,
            "rules": copy.deepcopy(self._rules),
        }
        if self._roles:
            spec["roles"] = copy.deepcopy(self._roles)
        if self._user_role_field is not None:
            spec["user_role_field"] = self._user_role_field
        return spec

    @property
    def rule_count(self) -> int:
        """Number of rules currently staged."""
        return len(self._rules)

    @property
    def role_count(self) -> int:
        """Number of roles currently declared."""
        return len(self._roles)

    def reset(self) -> "PolicyBuilder":
        """Discard all staged rules AND role definitions AND the user role
        field override. Reusable afterwards with a fresh slate.
        """
        self._rules.clear()
        self._roles.clear()
        self._user_role_field = None
        return self

    def apply(self) -> ApplyDeclarativeResponse:
        """Compile and apply the spec server-side.

        Emits ``POST /policies/declarative/:agent_id``. Raises
        :class:`AgentumError` with status 400 on DSL compile / Cedar parse
        failure, 403 on role or scope mismatch.
        """
        spec = self.build()
        d = self._http.post(f"policies/declarative/{self._agent_id}", body=spec)
        if not isinstance(d, dict):
            return ApplyDeclarativeResponse()
        return ApplyDeclarativeResponse.from_server(d)

    # ── internals ──────────────────────────────────────────────────────────

    def _http_rule(
        self,
        permit: bool,
        method: str,
        host: str,
        path_like: Optional[str],
        when_user: Optional[WhenUserInput],
        when_context: Optional[WhenContextInput],
        require_approval: bool,
        approval_config: Optional[Dict[str, int]],
    ) -> Dict[str, Any]:
        # ``*`` stays lowercase; specific verbs are upper-cased for the wire.
        m = method if method == "*" else method.upper()
        if m not in _HTTP_METHODS:
            raise ValueError(
                f"method must be one of {sorted(_HTTP_METHODS)}, got {method!r}"
            )
        rule: Dict[str, Any] = {
            "kind": "http",
            "permit": permit,
            "method": m,
            "host": host,
        }
        if path_like is not None:
            rule["path_like"] = path_like
        if when_user is not None:
            rule["when_user"] = _normalise_when_user(when_user)
        if when_context is not None:
            rule["when_context"] = _normalise_when_context(when_context)
        self._apply_hitl(rule, require_approval, approval_config)
        return rule

    def _mcp_rule(
        self,
        permit: bool,
        server: Optional[str],
        tool: str,
        when_user: Optional[WhenUserInput],
        when_context: Optional[WhenContextInput],
        require_approval: bool,
        approval_config: Optional[Dict[str, int]],
    ) -> Dict[str, Any]:
        rule: Dict[str, Any] = {
            "kind": "mcp_tool",
            "permit": permit,
            "tool": tool,
        }
        # Omit `server` when absent so the wire shape matches the Rust DSL's
        # `Option<String>` with `skip_serializing_if = Option::is_none`.
        # Empty strings are treated as absent to keep the SDK forgiving of
        # `server=""` builder calls.
        if server:
            rule["server"] = server
        if when_user is not None:
            rule["when_user"] = _normalise_when_user(when_user)
        if when_context is not None:
            rule["when_context"] = _normalise_when_context(when_context)
        self._apply_hitl(rule, require_approval, approval_config)
        return rule

    def _all_actions_rule(
        self,
        permit: bool,
        when_user: Optional[WhenUserInput],
        when_context: Optional[WhenContextInput],
        require_approval: bool,
        approval_config: Optional[Dict[str, int]],
    ) -> Dict[str, Any]:
        rule: Dict[str, Any] = {"kind": "all_actions", "permit": permit}
        if when_user is not None:
            rule["when_user"] = _normalise_when_user(when_user)
        if when_context is not None:
            rule["when_context"] = _normalise_when_context(when_context)
        self._apply_hitl(rule, require_approval, approval_config)
        return rule

    def _validate_hitl(
        self,
        is_forbid: bool,
        require_approval: bool,
        approval_config: Optional[Dict[str, int]],
        _caller: str,
    ) -> None:
        """Task 1.5.9 (G37) — reject caller-side bugs early.

        ``require_approval`` only has meaning on forbid rules (a HITL-gated
        permit is no-op), and ``approval_config`` without ``require_approval``
        signals the caller forgot to flip the flag. Numeric values must be
        positive integers (Cedar Long lower bound).
        """
        # Note: all `forbid_*` paths pass is_forbid=True so the permit guard
        # is actually enforced on the `permit_*` path by simply not accepting
        # a require_approval kwarg (keyword-only signatures).
        if approval_config is not None and not require_approval:
            raise ValueError(
                "approval_config is set but require_approval is False — "
                "pass require_approval=True or drop the config"
            )
        if approval_config is not None:
            ra = approval_config.get("required_approvals")
            ts = approval_config.get("timeout_seconds")
            if ra is not None and (not isinstance(ra, int) or isinstance(ra, bool) or ra <= 0):
                raise ValueError(
                    f"approval_config.required_approvals must be a positive int, got {ra!r}"
                )
            if ts is not None and (not isinstance(ts, int) or isinstance(ts, bool) or ts <= 0):
                raise ValueError(
                    f"approval_config.timeout_seconds must be a positive int, got {ts!r}"
                )

    def _apply_hitl(
        self,
        rule: Dict[str, Any],
        require_approval: bool,
        approval_config: Optional[Dict[str, int]],
    ) -> None:
        if require_approval:
            rule["require_approval"] = True
        if approval_config is not None:
            wire: Dict[str, int] = {}
            if "required_approvals" in approval_config and approval_config["required_approvals"] is not None:
                wire["required_approvals"] = int(approval_config["required_approvals"])
            if "timeout_seconds" in approval_config and approval_config["timeout_seconds"] is not None:
                wire["timeout_seconds"] = int(approval_config["timeout_seconds"])
            rule["approval_config"] = wire


def _validate_role_pattern_list(value: RolePatternList, label: str) -> Any:
    """Accept the string ``"*"`` or a list of pattern strings. Reject any
    other shape (dict, tuple, ``None`` passed positionally, etc.) with a
    clear error so caller-side bugs don't surface as opaque 400s on apply.
    """
    if isinstance(value, str):
        if value != "*":
            raise ValueError(
                f"{label} must be '*' or a list of patterns; got string {value!r}"
            )
        return "*"
    if isinstance(value, list):
        if not all(isinstance(p, str) and p for p in value):
            raise ValueError(
                f"{label} list entries must be non-empty strings"
            )
        return list(value)
    raise ValueError(
        f"{label} must be '*' or a list[str]; got {type(value).__name__}"
    )


# Public type alias so callers can annotate ``builder().apply()`` return sites
# without digging into ``admin.models``.
ApplyDeclarativeResult = ApplyDeclarativeResponse

__all__ = [
    "PolicyBuilder",
    "ApplyDeclarativeResult",
    "WhenUserInput",
    "WhenContextInput",
    "RolePatternList",
]
