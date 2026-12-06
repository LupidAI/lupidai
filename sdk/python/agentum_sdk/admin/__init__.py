"""
``agentum_sdk.admin`` — admin / management-plane SDK surface.

Keeps the runtime ``AgentumClient`` free of admin-only verbs (policy CRUD,
MCP server registration, API-key minting). A webapp that only needs
runtime auth flows can import ``AgentumClient`` without paying for any
admin code.

Typical use::

    from agentum_sdk import AgentumAdminClient

    admin = AgentumAdminClient(base_url="http://localhost:7071",
                               api_key=os.environ["AGENTUM_ADMIN_KEY"])
    admin.policies.put("agent-uuid", "permit(principal, action, resource);")
    admin.close()

For single-agent (scope-locked) callers::

    from agentum_sdk import AgentumAgentAdminClient

    client = AgentumAgentAdminClient(
        base_url="http://localhost:7071",
        api_key=os.environ["AGENTUM_SCOPED_KEY"],
        agent_id="a-uuid",
    )
    client.verify()              # fail fast if the key is not scoped correctly
    client.policies.put("permit(principal, action, resource);")

See ``SDK_AGENT_ONBOARDING_PLAN.md`` §1.3 for the three-client architecture.
"""

from .client import AgentumAdminClient
from .agent_scoped import AgentumAgentAdminClient
from .policy_builder import PolicyBuilder, ApplyDeclarativeResult
from .models import ApplyDeclarativeResponse
from .retention import ColdScanResponse, RetentionOutcome, RetentionStatus
from .tenant_audit_keys import RotateTenantAuditKeysResponse
from .tenant_classifications import (
    ClassificationRecord,
    ClassificationMatch,
    ListClassificationsResponse,
    TestClassificationResponse,
)
from .data_subjects import (
    DataSubjectExportResponse,
    DataSubjectHitlRequest,
    DataSubjectSession,
    DataSubjectsApi,
    SubjectType,
)

__all__ = [
    "AgentumAdminClient",
    "AgentumAgentAdminClient",
    "PolicyBuilder",
    "ApplyDeclarativeResult",
    "ApplyDeclarativeResponse",
    "ColdScanResponse",
    "RetentionOutcome",
    "RetentionStatus",
    "RotateTenantAuditKeysResponse",
    "ClassificationRecord",
    "ClassificationMatch",
    "ListClassificationsResponse",
    "TestClassificationResponse",
    "DataSubjectExportResponse",
    "DataSubjectHitlRequest",
    "DataSubjectSession",
    "DataSubjectsApi",
    "SubjectType",
]
