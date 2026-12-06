import 'dart:convert';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:test/test.dart';
import 'package:agentum_sdk/agentum_sdk.dart';

// ── Helpers ───────────────────────────────────────────────────────────────────

http.Client fakeMockClient(int status, dynamic body) {
  final encoded = body is String ? body : jsonEncode(body);
  return MockClient((_) async => http.Response(
        encoded,
        status,
        headers: {'content-type': 'application/json'},
      ));
}

/// Records the last request and returns a preset response.
class CapturingClient extends http.BaseClient {
  http.BaseRequest? lastRequest;
  final int status;
  final dynamic body;

  CapturingClient(this.status, this.body);

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    lastRequest = request;
    final encoded = body is String ? body as String : jsonEncode(body);
    return http.StreamedResponse(
      Stream.value(utf8.encode(encoded)),
      status,
      headers: {'content-type': 'application/json'},
    );
  }
}

AgentumClient makeClient(http.Client httpClient, {String token = 'test-token'}) {
  final c = AgentumClient(baseUrl: 'http://localhost:8080', httpClient: httpClient);
  if (token.isNotEmpty) c.setToken(token);
  return c;
}

// ── Fixtures ──────────────────────────────────────────────────────────────────

final agentJson = {
  'agent_id': 'ag1', 'name': 'test-bot', 'status': 'active',
  'owner_email': 'e@e.com', 'purpose': 'p', 'framework': 'f',
  'declared_tools': <String>[], 'data_classes': <String>[],
  'trust_level': 'medium', 'version': 1, 'created_at': '2024-01-01', 'updated_at': '2024-01-01',
};

final sessionJson = {
  'session_id': 's1', 'agent_id': 'ag1', 'jwt': 'tok',
  'started_at': '2024-01-01', 'status': 'active',
};

// ── Tests ─────────────────────────────────────────────────────────────────────

void main() {
  group('Health', () {
    test('returns status', () async {
      final c = makeClient(fakeMockClient(200, {'status': 'ok', 'version': '0.5.0'}));
      final r = await c.health();
      expect(r.status,  equals('ok'));
      expect(r.version, equals('0.5.0'));
    });

    test('hits /health endpoint', () async {
      final cap = CapturingClient(200, {'status': 'ok'});
      final c   = makeClient(cap);
      await c.health();
      expect(cap.lastRequest!.url.path, equals('/health'));
    });
  });

  group('Auth', () {
    test('setToken attaches Authorization header', () async {
      final cap = CapturingClient(200, agentJson);
      final c   = makeClient(cap, token: '');
      c.setToken('my-jwt');
      await c.getAgent('ag1');
      expect(cap.lastRequest!.headers['authorization'], equals('Bearer my-jwt'));
    });

    test('clearToken removes Authorization header', () async {
      final cap = CapturingClient(200, agentJson);
      final c   = makeClient(cap, token: 'initial');
      c.clearToken();
      await c.getAgent('ag1');
      expect(cap.lastRequest!.headers['authorization'], isNull);
    });

    test('token reflects set value', () {
      final c = makeClient(fakeMockClient(200, {}));
      c.setToken('abc123');
      expect(c.token, equals('abc123'));
    });
  });

  group('Agents', () {
    test('registerAgent returns data', () async {
      final resp = {'agent_id': 'ag1', 'name': 'bot', 'status': 'active', 'session_jwt': 'jwt1', 'public_key_pem': 'pem'};
      final c    = makeClient(fakeMockClient(201, resp));
      final r    = await c.registerAgent(name: 'bot', ownerEmail: 'e@e.com', purpose: 'p');
      expect(r['agent_id'],   equals('ag1'));
      expect(r['session_jwt'],equals('jwt1'));
    });

    test('getAgent returns Agent model', () async {
      final c     = makeClient(fakeMockClient(200, agentJson));
      final agent = await c.getAgent('ag1');
      expect(agent.agentId, equals('ag1'));
      expect(agent.name,    equals('test-bot'));
      expect(agent.status,  equals('active'));
    });

    test('listAgents handles array shape', () async {
      final json = [agentJson, {...agentJson, 'agent_id': 'a2', 'name': 'b2'}];
      final c    = makeClient(fakeMockClient(200, json));
      final list = await c.listAgents();
      expect(list.length,       equals(2));
      expect(list[0].agentId,   equals('ag1'));
    });

    test('listAgents handles object shape', () async {
      final c    = makeClient(fakeMockClient(200, {'agents': [agentJson]}));
      final list = await c.listAgents();
      expect(list.length,     equals(1));
      expect(list[0].agentId, equals('ag1'));
    });

    test('killAgent posts to kill endpoint', () async {
      final cap = CapturingClient(200, agentJson);
      final c   = makeClient(cap);
      await c.killAgent('ag1');
      expect(cap.lastRequest!.url.path, contains('agents/ag1/kill'));
      expect(cap.lastRequest!.method,   equals('POST'));
    });
  });

  group('Sessions', () {
    test('startSession returns Session model', () async {
      final c       = makeClient(fakeMockClient(201, sessionJson));
      final session = await c.startSession('ag1');
      expect(session.sessionId, equals('s1'));
      expect(session.agentId,   equals('ag1'));
    });

    test('endSession posts to end endpoint', () async {
      final cap = CapturingClient(204, '');
      final c   = makeClient(cap);
      await c.endSession('s1');
      expect(cap.lastRequest!.url.path, contains('sessions/s1/end'));
    });

    test('getSession returns Session model', () async {
      final c       = makeClient(fakeMockClient(200, sessionJson));
      final session = await c.getSession('s1');
      expect(session.sessionId, equals('s1'));
    });
  });

  group('Policy', () {
    test('simulatePolicy returns outcome', () async {
      final c = makeClient(fakeMockClient(200, {'outcome': 'Allow', 'rule_id': 'r1'}));
      final r = await c.simulatePolicy('ag1', 'http.get', 'https://example.com');
      expect(r.outcome, equals('Allow'));
      expect(r.ruleId,  equals('r1'));
    });

    test('isAllowed returns true on Allow', () async {
      final c = makeClient(fakeMockClient(200, {'outcome': 'Allow'}));
      expect(await c.isAllowed('ag1', 'http.get', 'https://example.com'), isTrue);
    });

    test('isAllowed returns false on Deny', () async {
      final c = makeClient(fakeMockClient(200, {'outcome': 'Deny'}));
      expect(await c.isAllowed('ag1', 'http.delete', 'https://example.com'), isFalse);
    });
  });

  group('Audit', () {
    test('listAudit returns events', () async {
      final json = [{'event_id': 'e1', 'event_type': 'http.get', 'ts': '2024-01-01', 'risk_score': 0.1}];
      final c    = makeClient(fakeMockClient(200, json));
      final evts = await c.listAudit();
      expect(evts.length,       equals(1));
      expect(evts[0].eventId,   equals('e1'));
    });

    test('ingestAuditEvent never throws on server error', () async {
      final c = makeClient(fakeMockClient(500, {'error': 'boom'}));
      await c.ingestAuditEvent('ag1', 's1', 'custom'); // must not throw
    });
  });

  group('Alerts', () {
    test('listAlerts returns alerts', () async {
      final json = [{'alert_id': 'al1', 'severity': 'high', 'title': 'Anomaly', 'acked': false, 'alert_type': 'anomaly', 'ts': '2024-01-01'}];
      final c    = makeClient(fakeMockClient(200, json));
      final list = await c.listAlerts();
      expect(list.length,      equals(1));
      expect(list[0].alertId,  equals('al1'));
      expect(list[0].title,    equals('Anomaly'));
    });

    test('ackAlert posts to ack endpoint and returns Alert', () async {
      final json = {'alert_id': 'al1', 'severity': 'high', 'title': 'Anomaly', 'acked': true, 'alert_type': 'anomaly', 'ts': '2024-01-01'};
      final cap  = CapturingClient(200, json);
      final c    = makeClient(cap);
      final a    = await c.ackAlert('al1', ackedBy: 'ops@example.com');
      expect(cap.lastRequest!.url.path, contains('alerts/al1/ack'));
      expect(a.acked, isTrue);
    });
  });

  group('Vault', () {
    test('issueCredential returns CredentialLease', () async {
      final json = {'lease_id': 'l1', 'agent_id': 'ag1', 'service_name': 'stripe', 'value': 'sk_test_123', 'expires_at': '2024-01-01T01:00:00Z'};
      final c    = makeClient(fakeMockClient(201, json));
      final l    = await c.issueCredential('ag1', 'stripe');
      expect(l.leaseId, equals('l1'));
      expect(l.value,   equals('sk_test_123'));
    });

    test('revokeCredential sends DELETE to vault/leases', () async {
      final cap = CapturingClient(204, '');
      final c   = makeClient(cap);
      await c.revokeCredential('l1');
      expect(cap.lastRequest!.method,   equals('DELETE'));
      expect(cap.lastRequest!.url.path, contains('vault/leases/l1'));
    });
  });

  group('Shadow Agents', () {
    test('listShadowAgents returns list', () async {
      final json = [{'shadow_id': 'sh1', 'detected_framework': 'langchain', 'first_seen': '2024-01-01', 'last_seen': '2024-01-01', 'request_count': 5, 'promoted': false}];
      final c    = makeClient(fakeMockClient(200, json));
      final list = await c.listShadowAgents();
      expect(list.length,                equals(1));
      expect(list[0].shadowId,           equals('sh1'));
      expect(list[0].detectedFramework,  equals('langchain'));
    });

    test('listShadowAgents uses /shadow not /agents/shadow', () async {
      final cap = CapturingClient(200, <Map<String, dynamic>>[]);
      final c   = makeClient(cap);
      await c.listShadowAgents();
      expect(cap.lastRequest!.url.path, contains('/api/v1/shadow'));
      expect(cap.lastRequest!.url.path, isNot(contains('agents/shadow')));
    });

    test('promoteShadowAgent posts to shadow/:id/promote', () async {
      final cap = CapturingClient(200, {'agent_id': 'ag1', 'name': 'promoted', 'status': 'active'});
      final c   = makeClient(cap);
      await c.promoteShadowAgent('sh1');
      expect(cap.lastRequest!.method,   equals('POST'));
      expect(cap.lastRequest!.url.path, contains('shadow/sh1/promote'));
    });
  });

  group('HITL', () {
    final hitlJson = {
      'request_id': 'hr1', 'agent_id': 'ag1', 'action': 'delete',
      'resource': 'db', 'status': 'pending',
    };

    test('listHitlRequests returns list', () async {
      final cap = CapturingClient(200, [hitlJson]);
      final c   = makeClient(cap);
      final list = await c.listHitlRequests();
      expect(list.length,        equals(1));
      expect(list[0].requestId,  equals('hr1'));
      expect(cap.lastRequest!.method,   equals('GET'));
      expect(cap.lastRequest!.url.path, contains('hitl/requests'));
    });

    test('getHitlRequest returns single request', () async {
      final cap = CapturingClient(200, hitlJson);
      final c   = makeClient(cap);
      final req = await c.getHitlRequest('hr1');
      expect(req.requestId, equals('hr1'));
      expect(cap.lastRequest!.method,   equals('GET'));
      expect(cap.lastRequest!.url.path, contains('hitl/requests/hr1'));
    });

    test('decideHitlRequest posts to decide endpoint', () async {
      final decided = {...hitlJson, 'status': 'decided', 'decision': 'approve'};
      final cap     = CapturingClient(200, decided);
      final c       = makeClient(cap);
      final req     = await c.decideHitlRequest('hr1', 'approve', reason: 'looks good');
      expect(req.decision, equals('approve'));
      expect(cap.lastRequest!.method,   equals('POST'));
      expect(cap.lastRequest!.url.path, contains('hitl/requests/hr1/decide'));
    });
  });

  group('Delegation', () {
    final delegationJson = {
      'token': 'del.tok.en', 'agent_id': 'ag1',
      'delegate_id': 'ag2', 'scope': 'read',
    };

    test('issueDelegation posts to agents/:id/delegate', () async {
      final cap = CapturingClient(200, delegationJson);
      final c   = makeClient(cap);
      final r   = await c.issueDelegation(agentId: 'ag1', delegateId: 'ag2', scope: 'read');
      expect(r['token'], equals('del.tok.en'));
      expect(cap.lastRequest!.method,   equals('POST'));
      expect(cap.lastRequest!.url.path, contains('agents/ag1/delegate'));
    });

    test('verifyDelegation sends GET to agents/:id/delegate/verify', () async {
      final cap = CapturingClient(200, delegationJson);
      final c   = makeClient(cap);
      await c.verifyDelegation('ag1', 'del.tok.en');
      expect(cap.lastRequest!.method,   equals('GET'));
      expect(cap.lastRequest!.url.path, contains('agents/ag1/delegate/verify'));
    });
  });

  group('Sessions (list)', () {
    test('listSessions returns list', () async {
      final cap = CapturingClient(200, [sessionJson]);
      final c   = makeClient(cap);
      final list = await c.listSessions();
      expect(list.length,        equals(1));
      expect(list[0].sessionId,  equals('s1'));
      expect(cap.lastRequest!.method,   equals('GET'));
      expect(cap.lastRequest!.url.path, contains('/api/v1/sessions'));
    });
  });

  group('Update Agent (PUT)', () {
    test('updateAgent uses PUT method', () async {
      final cap = CapturingClient(200, agentJson);
      final c   = makeClient(cap);
      await c.updateAgent('ag1', {'name': 'updated'});
      expect(cap.lastRequest!.method, equals('PUT'));
      expect(cap.lastRequest!.url.path, contains('agents/ag1'));
    });
  });

  group('MCP Servers', () {
    test('listMcpServers returns list', () async {
      final json = [{'server_id': 'sv1', 'name': 'filesystem', 'url': 'stdio://fs', 'status': 'active'}];
      final c    = makeClient(fakeMockClient(200, json));
      final list = await c.listMcpServers();
      expect(list.length,      equals(1));
      expect(list[0].serverId, equals('sv1'));
      expect(list[0].name,     equals('filesystem'));
    });
  });

  group('Error Handling', () {
    test('throws AgentumAuthException on 401', () async {
      final c = makeClient(fakeMockClient(401, {'error': 'unauthorized'}));
      expect(() => c.getAgent('ag1'), throwsA(isA<AgentumAuthException>()));
    });

    test('throws AgentumPermissionException on 403', () async {
      final c = makeClient(fakeMockClient(403, {'error': 'forbidden'}));
      expect(() => c.getAgent('ag1'), throwsA(isA<AgentumPermissionException>()));
    });

    test('throws AgentumNotFoundException on 404', () async {
      final c = makeClient(fakeMockClient(404, {'error': 'not found'}));
      expect(() => c.getAgent('missing'), throwsA(isA<AgentumNotFoundException>()));
    });

    test('throws AgentumConflictException on 409', () async {
      final c = makeClient(fakeMockClient(409, {'error': 'conflict'}));
      expect(() => c.registerAgent(name: 'dup', ownerEmail: 'e@e.com', purpose: 'p'),
          throwsA(isA<AgentumConflictException>()));
    });

    test('throws AgentumException on 500', () async {
      final c = makeClient(fakeMockClient(500, {'error': 'boom'}));
      expect(() => c.getAgent('ag1'), throwsA(isA<AgentumException>()));
    });

    test('exception message extracts error field', () async {
      final c = makeClient(fakeMockClient(404, {'error': 'specific message'}));
      try {
        await c.getAgent('ag1');
        fail('Expected exception');
      } on AgentumNotFoundException catch (e) {
        expect(e.message, contains('specific message'));
      }
    });
  });
}
