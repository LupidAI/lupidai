import 'dart:convert';
import 'package:http/http.dart' as http;

import 'exceptions.dart';
import 'models.dart';

export 'exceptions.dart';
export 'models.dart';

/// Agentum API client for Dart.
///
/// Uses `package:http` for HTTP transport, making it compatible with Flutter,
/// Dart CLI, and web runtimes without any platform-specific code.
///
/// ```dart
/// final client = AgentumClient(baseUrl: 'http://localhost:8080');
///
/// final agent = await client.registerAgent(
///   name:       'my-bot',
///   ownerEmail: 'owner@example.com',
///   purpose:    'data processing',
/// );
/// client.setToken(agent['session_jwt'] as String);
/// ```
class AgentumClient {
  static const _sdkVersion = '0.1.0';

  final String _baseUrl;
  final http.Client _httpClient;
  String? _token;
  String? _apiKey;

  AgentumClient({
    required String baseUrl,
    http.Client? httpClient,
    String? apiKey,
  })  : _baseUrl = baseUrl.replaceAll(RegExp(r'/$'), ''),
        _httpClient = httpClient ?? http.Client(),
        _apiKey = apiKey;

  // ── Auth ───────────────────────────────────────────────────────────────────

  /// Set the Bearer JWT used for authenticated API calls.
  void setToken(String token) => _token = token;

  /// Remove the Bearer JWT.
  void clearToken() => _token = null;

  /// Current Bearer token, or null if not set.
  String? get token => _token;

  /// Set the API key for management API auth (X-API-Key header).
  void setApiKey(String key) => _apiKey = key;

  /// Remove the API key.
  void clearApiKey() => _apiKey = null;

  /// Current API key, or null if not set.
  String? get apiKey => _apiKey;

  // ── Internal helpers ───────────────────────────────────────────────────────

  Uri _apiUri(String path, [Map<String, String?>? query]) {
    final stripped = path.replaceAll(RegExp(r'^/'), '');
    final uri = Uri.parse('$_baseUrl/api/v1/$stripped');
    if (query == null || query.isEmpty) return uri;
    final params = Map.fromEntries(
      query.entries.where((e) => e.value != null).map((e) => MapEntry(e.key, e.value!)),
    );
    return uri.replace(queryParameters: params);
  }

  Map<String, String> _headers({bool withBody = false}) => {
        'Accept': 'application/json',
        'User-Agent': 'agentum-dart-sdk/$_sdkVersion',
        if (_token != null) 'Authorization': 'Bearer $_token',
        if (_apiKey != null) 'X-API-Key': _apiKey!,
        if (withBody) 'Content-Type': 'application/json',
      };

  Future<Map<String, dynamic>> _send(http.Response response) {
    final body = response.body;
    Map<String, dynamic>? decoded;
    if (body.isNotEmpty) {
      try {
        final parsed = jsonDecode(body);
        if (parsed is Map<String, dynamic>) decoded = parsed;
      } catch (_) {}
    }

    if (response.statusCode >= 200 && response.statusCode < 300) {
      return Future.value(decoded ?? {});
    }

    final msg = decoded?['error'] as String? ?? 'HTTP ${response.statusCode}';
    throw switch (response.statusCode) {
      401 => AgentumAuthException(msg, decoded),
      403 => AgentumPermissionException(msg, decoded),
      404 => AgentumNotFoundException(msg, decoded),
      409 => AgentumConflictException(msg, decoded),
      _   => AgentumException(msg, response.statusCode, decoded),
    };
  }

  Future<dynamic> _sendRaw(http.Response response) {
    final body = response.body;
    dynamic decoded;
    if (body.isNotEmpty) {
      try {
        decoded = jsonDecode(body);
      } catch (_) {}
    }

    if (response.statusCode >= 200 && response.statusCode < 300) {
      return Future.value(decoded);
    }

    final msg = (decoded is Map ? decoded['error'] as String? : null)
        ?? 'HTTP ${response.statusCode}';
    throw switch (response.statusCode) {
      401 => AgentumAuthException(msg, decoded),
      403 => AgentumPermissionException(msg, decoded),
      404 => AgentumNotFoundException(msg, decoded),
      409 => AgentumConflictException(msg, decoded),
      _   => AgentumException(msg, response.statusCode, decoded),
    };
  }

  Future<Map<String, dynamic>> _get(String path, {Map<String, String?>? query}) async {
    final resp = await _httpClient.get(_apiUri(path, query), headers: _headers());
    return _send(resp);
  }

  Future<dynamic> _getRaw(String path, {Map<String, String?>? query}) async {
    final resp = await _httpClient.get(_apiUri(path, query), headers: _headers());
    return _sendRaw(resp);
  }

  Future<Map<String, dynamic>> _post(String path, [Map<String, dynamic>? body]) async {
    final resp = await _httpClient.post(
      _apiUri(path),
      headers: _headers(withBody: true),
      body: body != null ? jsonEncode(body) : '',
    );
    return _send(resp);
  }

  Future<void> _postVoid(String path, [Map<String, dynamic>? body]) async {
    final resp = await _httpClient.post(
      _apiUri(path),
      headers: _headers(withBody: true),
      body: body != null ? jsonEncode(body) : '',
    );
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      final decoded = resp.body.isNotEmpty ? jsonDecode(resp.body) : null;
      final msg = (decoded is Map ? decoded['error'] as String? : null)
          ?? 'HTTP ${resp.statusCode}';
      throw AgentumException(msg, resp.statusCode, decoded);
    }
  }

  Future<Map<String, dynamic>> _patch(String path, Map<String, dynamic> body) async {
    final resp = await _httpClient.patch(
      _apiUri(path),
      headers: _headers(withBody: true),
      body: jsonEncode(body),
    );
    return _send(resp);
  }

  Future<Map<String, dynamic>> _put(String path, Map<String, dynamic> body) async {
    final req = http.Request('PUT', _apiUri(path));
    req.headers.addAll(_headers(withBody: true));
    req.body = jsonEncode(body);
    final streamed = await _httpClient.send(req);
    final resp = await http.Response.fromStream(streamed);
    return _send(resp);
  }

  Future<void> _delete(String path) async {
    final req = http.Request('DELETE', _apiUri(path));
    req.headers.addAll(_headers());
    final streamed = await _httpClient.send(req);
    final resp = await http.Response.fromStream(streamed);
    if (resp.statusCode < 200 || resp.statusCode >= 300) {
      final decoded = resp.body.isNotEmpty ? jsonDecode(resp.body) : null;
      final msg = (decoded is Map ? decoded['error'] as String? : null)
          ?? 'HTTP ${resp.statusCode}';
      throw AgentumException(msg, resp.statusCode, decoded);
    }
  }

  // ── Health ─────────────────────────────────────────────────────────────────

  /// Check that the Agentum API is reachable and healthy.
  Future<HealthResponse> health() async {
    final resp = await _httpClient.get(
      Uri.parse('$_baseUrl/health'),
      headers: _headers(),
    );
    final data = await _send(resp);
    return HealthResponse.fromJson(data);
  }

  // ── Agents ─────────────────────────────────────────────────────────────────

  /// Register a new agent. Returns raw map (includes session_jwt).
  Future<Map<String, dynamic>> registerAgent({
    required String name,
    required String ownerEmail,
    required String purpose,
    String framework = 'agentum-dart-sdk',
    List<String> declaredTools = const [],
    List<String> dataClasses   = const [],
    String? ownerTeam,
    String? trustLevel,
  }) {
    final body = <String, dynamic>{
      'name':          name,
      'owner_email':   ownerEmail,
      'purpose':       purpose,
      'framework':     framework,
      'declared_tools': declaredTools,
      'data_classes':   dataClasses,
      if (ownerTeam  != null) 'owner_team':  ownerTeam,
      if (trustLevel != null) 'trust_level': trustLevel,
    };
    return _post('agents', body);
  }

  /// Fetch a single agent by ID.
  Future<Agent> getAgent(String agentId) async =>
      Agent.fromJson(await _get('agents/$agentId'));

  /// List agents with optional filters.
  Future<List<Agent>> listAgents({
    String? status,
    String? team,
    String? search,
    int? limit,
    int? offset,
  }) async {
    final q = <String, String?>{
      'status': status,
      'team':   team,
      'search': search,
      'limit':  limit?.toString(),
      'offset': offset?.toString(),
    };
    final raw = await _getRaw('agents', query: q);
    if (raw is List) {
      return raw.cast<Map<String, dynamic>>().map(Agent.fromJson).toList();
    }
    if (raw is Map<String, dynamic> && raw.containsKey('agents')) {
      return (raw['agents'] as List).cast<Map<String, dynamic>>().map(Agent.fromJson).toList();
    }
    return [];
  }

  /// Update mutable fields of an agent.
  Future<Agent> updateAgent(String agentId, Map<String, dynamic> fields) async =>
      Agent.fromJson(await _put('agents/$agentId', fields));

  /// Trigger the kill-switch.
  Future<Agent> killAgent(String agentId) async =>
      Agent.fromJson(await _post('agents/$agentId/kill'));

  // ── Sessions ───────────────────────────────────────────────────────────────

  /// List all sessions.
  Future<List<Session>> listSessions() async {
    final raw = await _getRaw('sessions');
    if (raw is List) return raw.cast<Map<String, dynamic>>().map(Session.fromJson).toList();
    if (raw is Map<String, dynamic> && raw.containsKey('sessions')) {
      return (raw['sessions'] as List).cast<Map<String, dynamic>>().map(Session.fromJson).toList();
    }
    return [];
  }

  /// Start a new session.
  Future<Session> startSession(String agentId) async =>
      Session.fromJson(await _post('sessions', {'agent_id': agentId}));

  /// End an active session.
  Future<void> endSession(String sessionId) => _postVoid('sessions/$sessionId/end');

  /// Fetch session details.
  Future<Session> getSession(String sessionId) async =>
      Session.fromJson(await _get('sessions/$sessionId'));

  // ── Policy ─────────────────────────────────────────────────────────────────

  /// Simulate a Cedar policy decision.
  Future<PolicySimulateResponse> simulatePolicy(
    String agentId, String action, String resource) async =>
      PolicySimulateResponse.fromJson(await _post('policies/simulate',
          {'agent_id': agentId, 'action': action, 'resource': resource}));

  /// Return true if Cedar policy allows the action on the resource.
  Future<bool> isAllowed(String agentId, String action, String resource) async {
    final r = await simulatePolicy(agentId, action, resource);
    return r.outcome == 'Allow';
  }

  // ── Audit ──────────────────────────────────────────────────────────────────

  /// Fetch recent audit events.
  Future<List<AuditEvent>> listAudit({int limit = 100, int? offset, String? agentId}) async {
    final raw = await _getRaw('audit', query: {
      'limit':    limit.toString(),
      'offset':   offset?.toString(),
      'agent_id': agentId,
    });
    if (raw is List) return raw.cast<Map<String, dynamic>>().map(AuditEvent.fromJson).toList();
    if (raw is Map<String, dynamic> && raw.containsKey('events')) {
      return (raw['events'] as List).cast<Map<String, dynamic>>().map(AuditEvent.fromJson).toList();
    }
    return [];
  }

  /// Ingest a custom audit event. Best-effort — never throws.
  Future<void> ingestAuditEvent(String agentId, String sessionId, String eventType,
      {String outcome = 'ok'}) async {
    try {
      await _post('audit/ingest', {
        'agent_id':   agentId,
        'session_id': sessionId,
        'event_type': eventType,
        'outcome':    outcome,
      });
    } catch (_) {
      // Audit must never block the agent
    }
  }

  // ── Alerts ─────────────────────────────────────────────────────────────────

  /// List security alerts.
  Future<List<Alert>> listAlerts({String? severity, String? agentId, int? limit}) async {
    final raw = await _getRaw('alerts', query: {
      'severity': severity,
      'agent_id': agentId,
      'limit':    limit?.toString(),
    });
    if (raw is List) return raw.cast<Map<String, dynamic>>().map(Alert.fromJson).toList();
    if (raw is Map<String, dynamic> && raw.containsKey('alerts')) {
      return (raw['alerts'] as List).cast<Map<String, dynamic>>().map(Alert.fromJson).toList();
    }
    return [];
  }

  /// Acknowledge an alert.
  Future<Alert> ackAlert(String alertId, {String? ackedBy}) async =>
      Alert.fromJson(await _post('alerts/$alertId/ack', {'acked_by': ackedBy}));

  // ── Vault / Credentials ────────────────────────────────────────────────────

  /// Issue a short-lived vault credential.
  Future<CredentialLease> issueCredential(String agentId, String serviceName) async =>
      CredentialLease.fromJson(await _post('vault/issue',
          {'agent_id': agentId, 'service_name': serviceName}));

  /// Revoke a vault credential lease.
  Future<void> revokeCredential(String leaseId) => _delete('vault/leases/$leaseId');

  // ── Shadow Agents ──────────────────────────────────────────────────────────

  /// List shadow (unregistered) agents.
  Future<List<ShadowAgent>> listShadowAgents() async {
    final raw = await _getRaw('shadow');
    if (raw is List) return raw.cast<Map<String, dynamic>>().map(ShadowAgent.fromJson).toList();
    if (raw is Map<String, dynamic> && raw.containsKey('shadow_agents')) {
      return (raw['shadow_agents'] as List).cast<Map<String, dynamic>>().map(ShadowAgent.fromJson).toList();
    }
    return [];
  }

  /// Promote a shadow agent to a registered agent.
  Future<Map<String, dynamic>> promoteShadowAgent(String shadowId) =>
      _post('shadow/$shadowId/promote');

  // ── MCP Servers ────────────────────────────────────────────────────────────

  /// List registered MCP servers.
  Future<List<McpServer>> listMcpServers() async {
    final raw = await _getRaw('mcp/servers');
    if (raw is List) return raw.cast<Map<String, dynamic>>().map(McpServer.fromJson).toList();
    if (raw is Map<String, dynamic> && raw.containsKey('servers')) {
      return (raw['servers'] as List).cast<Map<String, dynamic>>().map(McpServer.fromJson).toList();
    }
    return [];
  }

  /// Get a single MCP server by ID.
  Future<McpServer> getMcpServer(String serverId) async =>
      McpServer.fromJson(await _get('mcp/servers/$serverId'));

  // ── HITL ───────────────────────────────────────────────────────────────────

  /// List pending HITL requests.
  Future<List<HitlRequest>> listHitlRequests() async {
    final raw = await _getRaw('hitl/requests');
    if (raw is List) return raw.cast<Map<String, dynamic>>().map(HitlRequest.fromJson).toList();
    if (raw is Map<String, dynamic> && raw.containsKey('requests')) {
      return (raw['requests'] as List).cast<Map<String, dynamic>>().map(HitlRequest.fromJson).toList();
    }
    return [];
  }

  /// Fetch a single HITL request by ID.
  Future<HitlRequest> getHitlRequest(String requestId) async =>
      HitlRequest.fromJson(await _get('hitl/requests/$requestId'));

  /// Approve or deny a HITL request. [decision] must be "approve" or "deny".
  Future<HitlRequest> decideHitlRequest(String requestId, String decision, {String? reason}) async =>
      HitlRequest.fromJson(await _post('hitl/requests/$requestId/decide', {
        'decision': decision,
        if (reason != null) 'reason': reason,
      }));

  // ── Delegation ─────────────────────────────────────────────────────────────

  /// Issue a delegation token allowing [delegateId] to act on behalf of [agentId].
  Future<Map<String, dynamic>> issueDelegation({
    required String agentId,
    required String delegateId,
    required String scope,
  }) =>
      _post('agents/$agentId/delegate', {
        'delegate_id': delegateId,
        'scope':       scope,
      });

  /// Verify a delegation JWT for the given agent.
  Future<Map<String, dynamic>> verifyDelegation(String agentId, String token) =>
      _get('agents/$agentId/delegate/verify', query: {'token': token});

  /// Close the underlying HTTP client when done.
  void close() => _httpClient.close();
}
