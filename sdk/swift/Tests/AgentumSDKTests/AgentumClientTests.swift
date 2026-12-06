import Foundation
import Testing
@testable import AgentumSDK

// MARK: - Mock URLProtocol

/// Intercepts URLSession requests and returns preset responses without hitting the network.
final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var handler: ((URLRequest) -> (Data, HTTPURLResponse))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = MockURLProtocol.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.unknown))
            return
        }
        let (data, response) = handler(request)
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

// MARK: - Helpers

func makeClient(token: String = "test-token") -> AgentumClient {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [MockURLProtocol.self]
    let session = URLSession(configuration: config)
    let client  = AgentumClient(baseURL: URL(string: "http://localhost:8080")!, session: session)
    if !token.isEmpty { client.setToken(token) }
    return client
}

func mockResponse(status: Int = 200, json: String) -> (Data, HTTPURLResponse) {
    let data = json.data(using: .utf8)!
    let resp = HTTPURLResponse(
        url: URL(string: "http://localhost:8080")!,
        statusCode: status,
        httpVersion: "HTTP/1.1",
        headerFields: ["Content-Type": "application/json"]
    )!
    return (data, resp)
}

// MARK: - Tests

@Suite("AgentumClient", .serialized) struct AgentumClientTests {

    // ── Health ────────────────────────────────────────────────────────────────

    @Test func healthReturnsStatus() async throws {
        MockURLProtocol.handler = { _ in mockResponse(json: #"{"status":"ok","version":"0.5.0"}"#) }
        let result = try await makeClient().health()
        #expect(result.status == "ok")
        #expect(result.version == "0.5.0")
    }

    @Test func healthHitsHealthEndpoint() async throws {
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedPath = req.url?.path
            return mockResponse(json: #"{"status":"ok"}"#)
        }
        _ = try? await makeClient().health()
        #expect(capturedPath == "/health")
    }

    // ── Auth ──────────────────────────────────────────────────────────────────

    @Test func setTokenAttachesAuthorizationHeader() async throws {
        var capturedHeader: String?
        MockURLProtocol.handler = { req in
            capturedHeader = req.value(forHTTPHeaderField: "Authorization")
            return mockResponse(json: agentJSON)
        }
        let client = makeClient(token: "")
        client.setToken("my-jwt")
        _ = try? await client.getAgent(agentId: "ag1")
        #expect(capturedHeader == "Bearer my-jwt")
    }

    @Test func clearTokenRemovesHeader() async throws {
        var capturedHeader: String?
        MockURLProtocol.handler = { req in
            capturedHeader = req.value(forHTTPHeaderField: "Authorization")
            return mockResponse(json: agentJSON)
        }
        let client = makeClient(token: "initial")
        client.clearToken()
        _ = try? await client.getAgent(agentId: "ag1")
        #expect(capturedHeader == nil)
    }

    @Test func tokenReflectsSetValue() {
        let client = makeClient(token: "")
        client.setToken("abc123")
        #expect(client.token == "abc123")
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    @Test func registerAgentReturnsResponse() async throws {
        MockURLProtocol.handler = { _ in mockResponse(status: 201, json: #"{"agent_id":"ag1","name":"bot","status":"active","public_key_pem":"pem","session_jwt":"jwt1"}"#) }
        let result = try await makeClient().registerAgent(RegisterAgentRequest(name: "bot", ownerEmail: "e@e.com", purpose: "p"))
        #expect(result.agentId == "ag1")
        #expect(result.sessionJwt == "jwt1")
    }

    @Test func getAgentReturnsAgent() async throws {
        MockURLProtocol.handler = { _ in mockResponse(json: agentJSON) }
        let agent = try await makeClient().getAgent(agentId: "ag1")
        #expect(agent.agentId == "ag1")
        #expect(agent.name    == "test-bot")
        #expect(agent.status  == "active")
    }

    @Test func listAgentsHandlesArrayShape() async throws {
        let json = #"[{"agent_id":"a1","name":"b1","status":"active","owner_email":"","purpose":"","framework":"","declared_tools":[],"data_classes":[],"trust_level":"medium","version":1,"created_at":"","updated_at":""},{"agent_id":"a2","name":"b2","status":"active","owner_email":"","purpose":"","framework":"","declared_tools":[],"data_classes":[],"trust_level":"medium","version":1,"created_at":"","updated_at":""}]"#
        MockURLProtocol.handler = { _ in mockResponse(json: json) }
        let agents = try await makeClient().listAgents()
        #expect(agents.count == 2)
        #expect(agents[0].agentId == "a1")
    }

    @Test func listAgentsHandlesObjectShape() async throws {
        let json = #"{"agents":[{"agent_id":"a1","name":"b1","status":"active","owner_email":"","purpose":"","framework":"","declared_tools":[],"data_classes":[],"trust_level":"medium","version":1,"created_at":"","updated_at":""}]}"#
        var callCount = 0
        MockURLProtocol.handler = { _ in
            callCount += 1
            return mockResponse(json: json)
        }
        let agents = try await makeClient().listAgents()
        #expect(agents.count == 1)
        #expect(agents[0].agentId == "a1")
    }

    @Test func updateAgentUsesPut() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            return mockResponse(json: agentJSON)
        }
        _ = try? await makeClient().updateAgent(agentId: "ag1", request: UpdateAgentRequest(name: "new-name"))
        #expect(capturedMethod == "PUT")
        #expect(capturedPath?.hasSuffix("agents/ag1") == true)
    }

    @Test func killAgentPostsToKillEndpoint() async throws {
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedPath = req.url?.path
            return mockResponse(json: agentJSON)
        }
        _ = try? await makeClient().killAgent(agentId: "ag1")
        #expect(capturedPath?.hasSuffix("agents/ag1/kill") == true)
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    @Test func listSessionsHitsSessionsEndpoint() async throws {
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedPath = req.url?.path
            return mockResponse(json: "[\(sessionJSON)]")
        }
        _ = try? await makeClient().listSessions()
        #expect(capturedPath?.hasSuffix("sessions") == true)
    }

    @Test func startSessionReturnsSession() async throws {
        MockURLProtocol.handler = { _ in mockResponse(status: 201, json: sessionJSON) }
        let session = try await makeClient().startSession(agentId: "ag1")
        #expect(session.sessionId == "s1")
        #expect(session.agentId   == "ag1")
    }

    @Test func endSessionPostsToEndEndpoint() async throws {
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedPath = req.url?.path
            return mockResponse(status: 204, json: "")
        }
        try await makeClient().endSession(sessionId: "s1")
        #expect(capturedPath?.hasSuffix("sessions/s1/end") == true)
    }

    @Test func getSessionReturnsSession() async throws {
        MockURLProtocol.handler = { _ in mockResponse(json: sessionJSON) }
        let session = try await makeClient().getSession(sessionId: "s1")
        #expect(session.sessionId == "s1")
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    @Test func simulatePolicyReturnsOutcome() async throws {
        MockURLProtocol.handler = { _ in mockResponse(json: #"{"outcome":"Allow","rule_id":"r1","reason":"default allow"}"#) }
        let result = try await makeClient().simulatePolicy(agentId: "ag1", action: "http.get", resource: "https://example.com")
        #expect(result.outcome == "Allow")
        #expect(result.ruleId  == "r1")
    }

    @Test func isAllowedReturnsTrueOnAllow() async throws {
        MockURLProtocol.handler = { _ in mockResponse(json: #"{"outcome":"Allow"}"#) }
        let allowed = try await makeClient().isAllowed(agentId: "ag1", action: "http.get", resource: "https://example.com")
        #expect(allowed == true)
    }

    @Test func isAllowedReturnsFalseOnDeny() async throws {
        MockURLProtocol.handler = { _ in mockResponse(json: #"{"outcome":"Deny"}"#) }
        let allowed = try await makeClient().isAllowed(agentId: "ag1", action: "http.delete", resource: "https://example.com")
        #expect(allowed == false)
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    @Test func listAuditReturnsEvents() async throws {
        let json = #"[{"event_id":"e1","event_type":"http.get","ts":"2024-01-01T00:00:00Z","agent_id":"ag1","outcome":"allow","risk_score":0.1}]"#
        MockURLProtocol.handler = { _ in mockResponse(json: json) }
        let events = try await makeClient().listAudit()
        #expect(events.count == 1)
        #expect(events[0].eventId == "e1")
    }

    @Test func ingestAuditEventNeverThrows() async {
        MockURLProtocol.handler = { _ in mockResponse(status: 500, json: #"{"error":"boom"}"#) }
        await makeClient().ingestAuditEvent(agentId: "ag1", sessionId: "s1", eventType: "custom")
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    @Test func listAlertsReturnsAlerts() async throws {
        let json = #"[{"alert_id":"al1","agent_id":"ag1","alert_type":"anomaly","severity":"high","title":"Anomaly","acked":false,"ts":"2024-01-01T00:00:00Z"}]"#
        MockURLProtocol.handler = { _ in mockResponse(json: json) }
        let alerts = try await makeClient().listAlerts()
        #expect(alerts.count  == 1)
        #expect(alerts[0].alertId == "al1")
        #expect(alerts[0].title   == "Anomaly")
    }

    @Test func ackAlertPostsToAckEndpoint() async throws {
        var capturedPath: String?
        let json = #"{"alert_id":"al1","agent_id":"ag1","alert_type":"anomaly","severity":"high","title":"Anomaly","acked":true,"ts":"2024-01-01T00:00:00Z"}"#
        MockURLProtocol.handler = { req in
            capturedPath = req.url?.path
            return mockResponse(json: json)
        }
        let alert = try await makeClient().ackAlert(alertId: "al1", ackedBy: "ops@example.com")
        #expect(capturedPath?.hasSuffix("alerts/al1/ack") == true)
        #expect(alert.acked == true)
    }

    // ── Vault ─────────────────────────────────────────────────────────────────

    @Test func issueCredentialReturnsLease() async throws {
        let json = #"{"lease_id":"l1","agent_id":"ag1","service_name":"stripe","value":"sk_test_123","expires_at":"2024-01-01T01:00:00Z"}"#
        MockURLProtocol.handler = { _ in mockResponse(status: 201, json: json) }
        let lease = try await makeClient().issueCredential(agentId: "ag1", serviceName: "stripe")
        #expect(lease.leaseId == "l1")
        #expect(lease.value   == "sk_test_123")
    }

    @Test func revokeCredentialUsesDeleteOnLeasesPath() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            return mockResponse(status: 204, json: "")
        }
        try await makeClient().revokeCredential(leaseId: "l1")
        #expect(capturedMethod == "DELETE")
        #expect(capturedPath?.hasSuffix("vault/leases/l1") == true)
    }

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    @Test func listShadowAgentsHitsShadowPath() async throws {
        var capturedPath: String?
        let json = #"[{"shadow_id":"sh1","source_ip":"10.0.0.1","detected_framework":"langchain","first_seen":"2024-01-01T00:00:00Z","last_seen":"2024-01-01T00:00:00Z","request_count":5,"promoted":false}]"#
        MockURLProtocol.handler = { req in
            capturedPath = req.url?.path
            return mockResponse(json: json)
        }
        let shadows = try await makeClient().listShadowAgents()
        #expect(capturedPath?.hasSuffix("shadow") == true)
        #expect(shadows.count == 1)
        #expect(shadows[0].shadowId == "sh1")
        #expect(shadows[0].detectedFramework == "langchain")
    }

    @Test func promoteShadowAgentPostsToPromotePath() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            return mockResponse(json: agentJSON)
        }
        _ = try? await makeClient().promoteShadowAgent(shadowId: "sh1")
        #expect(capturedMethod == "POST")
        #expect(capturedPath?.hasSuffix("shadow/sh1/promote") == true)
    }

    // ── MCP Servers ───────────────────────────────────────────────────────────

    @Test func listMcpServersReturnsList() async throws {
        let json = #"[{"server_id":"sv1","name":"filesystem","url":"stdio://fs","status":"active"}]"#
        MockURLProtocol.handler = { _ in mockResponse(json: json) }
        let servers = try await makeClient().listMcpServers()
        #expect(servers.count == 1)
        #expect(servers[0].serverId == "sv1")
        #expect(servers[0].name     == "filesystem")
    }

    // ── HITL ──────────────────────────────────────────────────────────────────

    @Test func listHitlRequestsHitsCorrectEndpoint() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        let json = #"[{"request_id":"req1","agent_id":"ag1","action":"db.write","resource":"prod-db","status":"pending","created_at":"2024-01-01T00:00:00Z"}]"#
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            return mockResponse(json: json)
        }
        let requests = try await makeClient().listHitlRequests()
        #expect(capturedMethod == "GET")
        #expect(capturedPath?.hasSuffix("hitl/requests") == true)
        #expect(requests.count == 1)
        #expect(requests[0].requestId == "req1")
    }

    @Test func getHitlRequestHitsCorrectEndpoint() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        let json = #"{"request_id":"req1","agent_id":"ag1","action":"db.write","resource":"prod-db","status":"pending","created_at":"2024-01-01T00:00:00Z"}"#
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            return mockResponse(json: json)
        }
        let req = try await makeClient().getHitlRequest(requestId: "req1")
        #expect(capturedMethod == "GET")
        #expect(capturedPath?.hasSuffix("hitl/requests/req1") == true)
        #expect(req.requestId == "req1")
    }

    @Test func decideHitlRequestPostsToDecidePath() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        var capturedBody: [String: String]?
        let json = #"{"request_id":"req1","status":"approved","decision":"approve"}"#
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            if let data = req.httpBody {
                capturedBody = try? JSONDecoder().decode([String: String].self, from: data)
            }
            return mockResponse(json: json)
        }
        let result = try await makeClient().decideHitlRequest(requestId: "req1", decision: "approve", reason: "looks good")
        #expect(capturedMethod == "POST")
        #expect(capturedPath?.hasSuffix("hitl/requests/req1/decide") == true)
        #expect(capturedBody?["decision"] == "approve")
        #expect(result.status == "approved")
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    @Test func issueDelegationPostsToAgentDelegatePath() async throws {
        var capturedMethod: String?
        var capturedPath: String?
        var capturedBody: [String: String]?
        let json = #"{"delegation_token":"deltoken","expires_at":"2099-01-01T00:00:00Z"}"#
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedPath   = req.url?.path
            if let data = req.httpBody {
                capturedBody = try? JSONDecoder().decode([String: String].self, from: data)
            }
            return mockResponse(json: json)
        }
        let result = try await makeClient().issueDelegation(agentId: "a1", delegateId: "a2", scope: ["read"])
        #expect(capturedMethod == "POST")
        #expect(capturedPath?.hasSuffix("agents/a1/delegate") == true)
        #expect(capturedBody?["delegate_id"] == "a2")
        #expect(result.delegationToken == "deltoken")
    }

    @Test func verifyDelegationHitsVerifyPath() async throws {
        var capturedMethod: String?
        var capturedURL: URL?
        let json = #"{"valid":true,"agent_id":"a1","delegate_id":"a2"}"#
        MockURLProtocol.handler = { req in
            capturedMethod = req.httpMethod
            capturedURL    = req.url
            return mockResponse(json: json)
        }
        let result = try await makeClient().verifyDelegation(agentId: "a1", token: "deltoken")
        #expect(capturedMethod == "GET")
        #expect(capturedURL?.path.hasSuffix("agents/a1/delegate/verify") == true)
        #expect(capturedURL?.query?.contains("token=deltoken") == true)
        #expect(result.valid == true)
    }

    // ── Error Handling ────────────────────────────────────────────────────────

    @Test func throws401AsUnauthorized() async {
        MockURLProtocol.handler = { _ in mockResponse(status: 401, json: #"{"error":"unauthorized"}"#) }
        do {
            _ = try await makeClient().getAgent(agentId: "ag1")
            Issue.record("Expected error")
        } catch AgentumError.unauthorized { }
          catch { Issue.record("Wrong error: \(error)") }
    }

    @Test func throws403AsForbidden() async {
        MockURLProtocol.handler = { _ in mockResponse(status: 403, json: #"{"error":"forbidden"}"#) }
        do {
            _ = try await makeClient().getAgent(agentId: "ag1")
            Issue.record("Expected error")
        } catch AgentumError.forbidden { }
          catch { Issue.record("Wrong error: \(error)") }
    }

    @Test func throws404AsNotFound() async {
        MockURLProtocol.handler = { _ in mockResponse(status: 404, json: #"{"error":"not found"}"#) }
        do {
            _ = try await makeClient().getAgent(agentId: "ag1")
            Issue.record("Expected error")
        } catch AgentumError.notFound { }
          catch { Issue.record("Wrong error: \(error)") }
    }

    @Test func throws409AsConflict() async {
        MockURLProtocol.handler = { _ in mockResponse(status: 409, json: #"{"error":"conflict"}"#) }
        do {
            _ = try await makeClient().registerAgent(RegisterAgentRequest(name: "dup", ownerEmail: "e@e.com", purpose: "p"))
            Issue.record("Expected error")
        } catch AgentumError.conflict { }
          catch { Issue.record("Wrong error: \(error)") }
    }

    @Test func throws500AsServerError() async {
        MockURLProtocol.handler = { _ in mockResponse(status: 500, json: #"{"error":"boom"}"#) }
        do {
            _ = try await makeClient().getAgent(agentId: "ag1")
            Issue.record("Expected error")
        } catch AgentumError.serverError(500, _) { }
          catch { Issue.record("Wrong error: \(error)") }
    }
}

// MARK: - Test fixtures

private let agentJSON = #"{"agent_id":"ag1","name":"test-bot","status":"active","owner_email":"e@e.com","purpose":"p","framework":"f","declared_tools":[],"data_classes":[],"trust_level":"medium","version":1,"created_at":"2024-01-01T00:00:00Z","updated_at":"2024-01-01T00:00:00Z"}"#

private let sessionJSON = #"{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01T00:00:00Z","status":"active"}"#
