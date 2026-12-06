package io.agentum.sdk

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

// ── Agent ─────────────────────────────────────────────────────────────────────

@Serializable
data class RegisterAgentRequest(
    val name: String,
    @SerialName("owner_email") val ownerEmail: String,
    val purpose: String,
    val framework: String = "agentum-kotlin-sdk",
    @SerialName("declared_tools") val declaredTools: List<String> = emptyList(),
    @SerialName("data_classes")   val dataClasses:   List<String> = emptyList(),
    @SerialName("owner_team")     val ownerTeam:     String?      = null,
    @SerialName("trust_level")    val trustLevel:    String?      = null,
)

@Serializable
data class RegisterAgentResponse(
    @SerialName("agent_id")       val agentId:      String,
    val name:                                        String,
    val status:                                      String,
    @SerialName("public_key_pem") val publicKeyPem:  String = "",
    @SerialName("session_jwt")    val sessionJwt:    String,
)

@Serializable
data class Agent(
    @SerialName("agent_id")       val agentId:       String,
    val name:                                         String,
    @SerialName("owner_email")    val ownerEmail:     String = "",
    @SerialName("owner_team")     val ownerTeam:      String? = null,
    val purpose:                                      String = "",
    val framework:                                    String = "",
    @SerialName("declared_tools") val declaredTools:  List<String> = emptyList(),
    @SerialName("data_classes")   val dataClasses:    List<String> = emptyList(),
    @SerialName("trust_level")    val trustLevel:     String = "medium",
    val status:                                       String,
    val version:                                      Int    = 0,
    @SerialName("created_at")     val createdAt:      String = "",
    @SerialName("updated_at")     val updatedAt:      String = "",
    @SerialName("last_active")    val lastActive:     String? = null,
)

@Serializable
data class UpdateAgentRequest(
    @SerialName("owner_email")    val ownerEmail:    String?      = null,
    @SerialName("owner_team")     val ownerTeam:     String?      = null,
    val purpose:                                     String?      = null,
    val framework:                                   String?      = null,
    @SerialName("declared_tools") val declaredTools: List<String>? = null,
    @SerialName("data_classes")   val dataClasses:   List<String>? = null,
    @SerialName("trust_level")    val trustLevel:    String?      = null,
)

// ── Sessions ──────────────────────────────────────────────────────────────────

@Serializable
data class Session(
    @SerialName("session_id") val sessionId: String,
    @SerialName("agent_id")   val agentId:   String,
    val jwt:                                  String = "",
    @SerialName("started_at") val startedAt: String = "",
    @SerialName("ended_at")   val endedAt:   String? = null,
    val status:                               String = "",
)

// ── Policy ────────────────────────────────────────────────────────────────────

@Serializable
data class PolicySimulateResponse(
    val outcome:                         String,
    @SerialName("rule_id") val ruleId:  String? = null,
    val reason:                          String? = null,
)

// ── Audit ─────────────────────────────────────────────────────────────────────

@Serializable
data class AuditEvent(
    @SerialName("event_id")   val eventId:   String,
    @SerialName("event_type") val eventType: String,
    val ts:                                   String = "",
    @SerialName("agent_id")   val agentId:   String? = null,
    @SerialName("session_id") val sessionId: String? = null,
    val outcome:                              String? = null,
    @SerialName("risk_score") val riskScore: Double  = 0.0,
)

// ── Alerts ────────────────────────────────────────────────────────────────────

@Serializable
data class Alert(
    @SerialName("alert_id")   val alertId:   String,
    val ts:                                   String = "",
    @SerialName("agent_id")   val agentId:   String? = null,
    @SerialName("alert_type") val alertType: String = "",
    val severity:                             String,
    val title:                                String,
    val acked:                                Boolean = false,
    @SerialName("acked_by")   val ackedBy:   String? = null,
)

// ── Vault / Credentials ───────────────────────────────────────────────────────

@Serializable
data class CredentialLease(
    @SerialName("lease_id")     val leaseId:     String,
    @SerialName("agent_id")     val agentId:     String,
    @SerialName("service_name") val serviceName: String,
    val value:                                    String,
    @SerialName("expires_at")   val expiresAt:   String,
)

// ── Shadow Agents ─────────────────────────────────────────────────────────────

@Serializable
data class ShadowAgent(
    @SerialName("shadow_id")          val shadowId:          String,
    @SerialName("source_ip")          val sourceIp:          String? = null,
    @SerialName("detected_framework") val detectedFramework: String? = null,
    val endpoint:                                             String? = null,
    @SerialName("first_seen")         val firstSeen:         String = "",
    @SerialName("last_seen")          val lastSeen:          String = "",
    @SerialName("request_count")      val requestCount:      Int    = 0,
    val promoted:                                             Boolean = false,
)

// ── MCP Servers ───────────────────────────────────────────────────────────────

@Serializable
data class McpServer(
    @SerialName("server_id")     val serverId:     String,
    val name:                                       String,
    val url:                                        String = "",
    val status:                                     String = "",
    @SerialName("registered_at") val registeredAt: String? = null,
)

// ── Health ────────────────────────────────────────────────────────────────────

@Serializable
data class HealthResponse(
    val status:  String,
    val version: String? = null,
)

// ── HITL (Human-in-the-Loop) ──────────────────────────────────────────────────

@Serializable
data class HitlRequest(
    @SerialName("request_id")       val requestId:      String,
    @SerialName("agent_id")         val agentId:        String,
    @SerialName("session_id")       val sessionId:      String? = null,
    val action:                                          String,
    val resource:                                        String,
    val reason:                                          String? = null,
    val status:                                          String,
    @SerialName("decided_by")       val decidedBy:      String? = null,
    @SerialName("decision_reason")  val decisionReason: String? = null,
    @SerialName("created_at")       val createdAt:      String = "",
    @SerialName("decided_at")       val decidedAt:      String? = null,
)

@Serializable
data class HitlDecision(
    val decision: String,           // "approve" or "deny"
    val reason:   String? = null,
)

@Serializable
data class HitlDecisionResponse(
    @SerialName("request_id")      val requestId:      String,
    val status:                                         String,
    @SerialName("decided_by")      val decidedBy:      String? = null,
    @SerialName("decision_reason") val decisionReason: String? = null,
    @SerialName("decided_at")      val decidedAt:      String,
)

// ── Delegation ────────────────────────────────────────────────────────────────

@Serializable
data class IssueDelegationRequest(
    @SerialName("delegate_id") val delegateId:  String,
    val scope:                                   List<String>,
    @SerialName("ttl_seconds") val ttlSeconds:  Int? = null,
)

@Serializable
data class DelegationResponse(
    @SerialName("delegation_token") val delegationToken: String,
    @SerialName("expires_at")       val expiresAt:       String,
)

@Serializable
data class DelegationVerifyResponse(
    val valid:                                    Boolean,
    @SerialName("delegator_id") val delegatorId: String? = null,
    @SerialName("delegate_id")  val delegateId:  String? = null,
    val scope:                                    List<String> = emptyList(),
    @SerialName("expires_at")   val expiresAt:   String? = null,
)
