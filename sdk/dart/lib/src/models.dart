// ── Agent ─────────────────────────────────────────────────────────────────────

class Agent {
  final String agentId;
  final String name;
  final String ownerEmail;
  final String? ownerTeam;
  final String purpose;
  final String framework;
  final List<String> declaredTools;
  final List<String> dataClasses;
  final String trustLevel;
  final String status;
  final int version;
  final String createdAt;
  final String updatedAt;
  final String? lastActive;

  const Agent({
    required this.agentId,
    required this.name,
    this.ownerEmail = '',
    this.ownerTeam,
    this.purpose = '',
    this.framework = '',
    this.declaredTools = const [],
    this.dataClasses = const [],
    this.trustLevel = 'medium',
    required this.status,
    this.version = 0,
    this.createdAt = '',
    this.updatedAt = '',
    this.lastActive,
  });

  factory Agent.fromJson(Map<String, dynamic> j) => Agent(
        agentId:      j['agent_id']       as String? ?? '',
        name:         j['name']           as String? ?? '',
        ownerEmail:   j['owner_email']    as String? ?? '',
        ownerTeam:    j['owner_team']     as String?,
        purpose:      j['purpose']        as String? ?? '',
        framework:    j['framework']      as String? ?? '',
        declaredTools:(j['declared_tools'] as List?)?.cast<String>() ?? [],
        dataClasses:  (j['data_classes']  as List?)?.cast<String>() ?? [],
        trustLevel:   j['trust_level']    as String? ?? 'medium',
        status:       j['status']         as String? ?? '',
        version:      j['version']        as int?    ?? 0,
        createdAt:    j['created_at']     as String? ?? '',
        updatedAt:    j['updated_at']     as String? ?? '',
        lastActive:   j['last_active']    as String?,
      );
}

// ── Session ───────────────────────────────────────────────────────────────────

class Session {
  final String sessionId;
  final String agentId;
  final String jwt;
  final String startedAt;
  final String? endedAt;
  final String status;

  const Session({
    required this.sessionId,
    required this.agentId,
    this.jwt = '',
    this.startedAt = '',
    this.endedAt,
    this.status = '',
  });

  factory Session.fromJson(Map<String, dynamic> j) => Session(
        sessionId: j['session_id'] as String? ?? '',
        agentId:   j['agent_id']   as String? ?? '',
        jwt:       j['jwt']        as String? ?? '',
        startedAt: j['started_at'] as String? ?? '',
        endedAt:   j['ended_at']   as String?,
        status:    j['status']     as String? ?? '',
      );
}

// ── Policy ────────────────────────────────────────────────────────────────────

class PolicySimulateResponse {
  final String outcome;
  final String? ruleId;
  final String? reason;

  const PolicySimulateResponse({required this.outcome, this.ruleId, this.reason});

  factory PolicySimulateResponse.fromJson(Map<String, dynamic> j) =>
      PolicySimulateResponse(
        outcome: j['outcome'] as String? ?? '',
        ruleId:  j['rule_id'] as String?,
        reason:  j['reason']  as String?,
      );
}

// ── Audit ─────────────────────────────────────────────────────────────────────

class AuditEvent {
  final String eventId;
  final String eventType;
  final String ts;
  final String? agentId;
  final String? sessionId;
  final String? outcome;
  final double riskScore;

  const AuditEvent({
    required this.eventId,
    required this.eventType,
    this.ts = '',
    this.agentId,
    this.sessionId,
    this.outcome,
    this.riskScore = 0.0,
  });

  factory AuditEvent.fromJson(Map<String, dynamic> j) => AuditEvent(
        eventId:   j['event_id']   as String? ?? '',
        eventType: j['event_type'] as String? ?? '',
        ts:        j['ts']         as String? ?? '',
        agentId:   j['agent_id']   as String?,
        sessionId: j['session_id'] as String?,
        outcome:   j['outcome']    as String?,
        riskScore: (j['risk_score'] as num?)?.toDouble() ?? 0.0,
      );
}

// ── Alerts ────────────────────────────────────────────────────────────────────

class Alert {
  final String alertId;
  final String ts;
  final String? agentId;
  final String alertType;
  final String severity;
  final String title;
  final bool acked;
  final String? ackedBy;

  const Alert({
    required this.alertId,
    this.ts = '',
    this.agentId,
    this.alertType = '',
    required this.severity,
    required this.title,
    this.acked = false,
    this.ackedBy,
  });

  factory Alert.fromJson(Map<String, dynamic> j) => Alert(
        alertId:   j['alert_id']   as String? ?? '',
        ts:        j['ts']         as String? ?? '',
        agentId:   j['agent_id']   as String?,
        alertType: j['alert_type'] as String? ?? '',
        severity:  j['severity']   as String? ?? '',
        title:     j['title']      as String? ?? '',
        acked:     j['acked']      as bool?   ?? false,
        ackedBy:   j['acked_by']   as String?,
      );
}

// ── Vault ─────────────────────────────────────────────────────────────────────

class CredentialLease {
  final String leaseId;
  final String agentId;
  final String serviceName;
  final String value;
  final String expiresAt;

  const CredentialLease({
    required this.leaseId,
    required this.agentId,
    required this.serviceName,
    required this.value,
    required this.expiresAt,
  });

  factory CredentialLease.fromJson(Map<String, dynamic> j) => CredentialLease(
        leaseId:     j['lease_id']     as String? ?? '',
        agentId:     j['agent_id']     as String? ?? '',
        serviceName: j['service_name'] as String? ?? '',
        value:       j['value']        as String? ?? '',
        expiresAt:   j['expires_at']   as String? ?? '',
      );
}

// ── Shadow Agents ─────────────────────────────────────────────────────────────

class ShadowAgent {
  final String shadowId;
  final String? sourceIp;
  final String? detectedFramework;
  final String? endpoint;
  final String firstSeen;
  final String lastSeen;
  final int requestCount;
  final bool promoted;

  const ShadowAgent({
    required this.shadowId,
    this.sourceIp,
    this.detectedFramework,
    this.endpoint,
    this.firstSeen = '',
    this.lastSeen = '',
    this.requestCount = 0,
    this.promoted = false,
  });

  factory ShadowAgent.fromJson(Map<String, dynamic> j) => ShadowAgent(
        shadowId:          j['shadow_id']          as String? ?? '',
        sourceIp:          j['source_ip']          as String?,
        detectedFramework: j['detected_framework'] as String?,
        endpoint:          j['endpoint']           as String?,
        firstSeen:         j['first_seen']         as String? ?? '',
        lastSeen:          j['last_seen']          as String? ?? '',
        requestCount:      j['request_count']      as int?    ?? 0,
        promoted:          j['promoted']           as bool?   ?? false,
      );
}

// ── MCP Servers ───────────────────────────────────────────────────────────────

class McpServer {
  final String serverId;
  final String name;
  final String url;
  final String status;
  final String? registeredAt;

  const McpServer({
    required this.serverId,
    required this.name,
    this.url = '',
    this.status = '',
    this.registeredAt,
  });

  factory McpServer.fromJson(Map<String, dynamic> j) => McpServer(
        serverId:     j['server_id']     as String? ?? '',
        name:         j['name']          as String? ?? '',
        url:          j['url']           as String? ?? '',
        status:       j['status']        as String? ?? '',
        registeredAt: j['registered_at'] as String?,
      );
}

// ── HITL ──────────────────────────────────────────────────────────────────────

class HitlRequest {
  final String requestId;
  final String? agentId;
  final String? sessionId;
  final String action;
  final String resource;
  final String? reason;
  final String status;
  final String? decision;
  final String? decidedBy;
  final String createdAt;
  final String? decidedAt;

  const HitlRequest({
    required this.requestId,
    this.agentId,
    this.sessionId,
    this.action = '',
    this.resource = '',
    this.reason,
    this.status = '',
    this.decision,
    this.decidedBy,
    this.createdAt = '',
    this.decidedAt,
  });

  factory HitlRequest.fromJson(Map<String, dynamic> j) => HitlRequest(
        requestId:  j['request_id']  as String? ?? '',
        agentId:    j['agent_id']    as String?,
        sessionId:  j['session_id']  as String?,
        action:     j['action']      as String? ?? '',
        resource:   j['resource']    as String? ?? '',
        reason:     j['reason']      as String?,
        status:     j['status']      as String? ?? '',
        decision:   j['decision']    as String?,
        decidedBy:  j['decided_by']  as String?,
        createdAt:  j['created_at']  as String? ?? '',
        decidedAt:  j['decided_at']  as String?,
      );
}

// ── Health ────────────────────────────────────────────────────────────────────

class HealthResponse {
  final String status;
  final String? version;

  const HealthResponse({required this.status, this.version});

  factory HealthResponse.fromJson(Map<String, dynamic> j) => HealthResponse(
        status:  j['status']  as String? ?? '',
        version: j['version'] as String?,
      );
}
