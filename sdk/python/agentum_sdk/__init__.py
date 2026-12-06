"""
Agentum Python SDK
==================

Low-level client + framework-specific wrappers for LangChain, CrewAI and AutoGen.

Quick start::

    from agentum_sdk import AgentumClient

    client = AgentumClient("http://localhost:8080")
    agent  = client.register_agent("my-bot", "owner@example.com", "data-processing")
    client.set_token(agent["session_jwt"])

    # Check a Cedar policy before acting
    result = client.simulate_policy(agent["agent_id"], "http.post", "https://api.example.com")
    if result["outcome"] == "Allow":
        ...  # proceed

    client.end_session(agent["session_id"])

Public API summary
------------------

Agent management:
    register_agent, get_agent, list_agents, update_agent, kill_agent

Session management:
    start_session, end_session, get_session, list_sessions

Policy:
    simulate_policy, is_allowed, list_policies

Audit:
    list_audit, ingest_audit_event

Vault credentials:
    issue_credential, revoke_credential, revoke_agent_credentials, list_vault_leases

Alerts:
    list_alerts, ack_alert

Shadow agents:
    list_shadow_agents, promote_shadow_agent

MCP:
    list_mcp_servers, get_mcp_server, list_mcp_sessions

Human-in-the-loop (HITL):
    list_hitl_requests, get_hitl_request, decide_hitl_request

Delegation:
    issue_delegation, verify_delegation

Compliance:
    list_compliance_report

Health:
    health

Framework wrappers live in :mod:`agentum_sdk.frameworks`:

- :mod:`agentum_sdk.frameworks.langchain`
- :mod:`agentum_sdk.frameworks.crewai`
- :mod:`agentum_sdk.frameworks.autogen`
"""

from .client import AgentumClient, MitmProxyConfig
from .session import AgentumSession
from .models import (
    Agent,
    Alert,
    AuditEvent,
    ComplianceReport,
    CredentialLease,
    DelegationResponse,
    HealthResponse,
    HitlAdvice,
    HitlRequest,
    McpServer,
    McpSession,
    Policy,
    PolicySimulateResponse,
    RegisterAgentResponse,
    Session,
    ShadowAgent,
    parse_hitl_advice,
)
from .errors import (
    AgentumError,
    AgentumAuthError,
    AgentumPermissionError,
    AgentumRoleInsufficientError,
    AgentumNotFoundError,
    AgentumConflictError,
    AgentumScopeMismatchError,
    AgentumHitlTimeoutError,
    AgentumHitlDeniedError,
)
from .admin import (
    AgentumAdminClient,
    AgentumAgentAdminClient,
    ApplyDeclarativeResponse,
    ApplyDeclarativeResult,
    PolicyBuilder,
)

from .lite import init, wrap
from .guard import agentum_guard
from .simulate_cache import (
    SimulateDecisionCache,
    parse_max_age_ms,
    stable_stringify,
)
from .tracing import (
    TraceContext,
    TracingProvider,
    format_traceparent,
    mint_trace_context,
    parse_traceparent,
    resolve_trace_context,
)

__all__ = [
    # SDK-Lite (zero-config governance)
    "init",
    "wrap",
    # Framework-agnostic guard
    "agentum_guard",
    # Full client
    "AgentumClient",
    "AgentumSession",
    "MitmProxyConfig",
    # Admin surface
    "AgentumAdminClient",
    "AgentumAgentAdminClient",
    "PolicyBuilder",
    "ApplyDeclarativeResponse",
    "ApplyDeclarativeResult",
    # Errors
    "AgentumError",
    "AgentumAuthError",
    "AgentumPermissionError",
    "AgentumRoleInsufficientError",
    "AgentumNotFoundError",
    "AgentumConflictError",
    "AgentumScopeMismatchError",
    "AgentumHitlTimeoutError",
    "AgentumHitlDeniedError",
    # Models
    "Agent",
    "Alert",
    "AuditEvent",
    "ComplianceReport",
    "CredentialLease",
    "DelegationResponse",
    "HealthResponse",
    "HitlAdvice",
    "HitlRequest",
    "McpServer",
    "McpSession",
    "Policy",
    "PolicySimulateResponse",
    "RegisterAgentResponse",
    "Session",
    "ShadowAgent",
    "parse_hitl_advice",
    # Sprint 3.3 — W3C Trace Context
    "TraceContext",
    "TracingProvider",
    "format_traceparent",
    "mint_trace_context",
    "parse_traceparent",
    "resolve_trace_context",
    # Sprint 3.4 — SDK-side decision cache
    "SimulateDecisionCache",
    "parse_max_age_ms",
    "stable_stringify",
]
__version__ = "0.1.0"
