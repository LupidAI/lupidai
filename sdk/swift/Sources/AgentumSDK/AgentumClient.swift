import Foundation

/// Agentum API client for Swift.
///
/// Uses `URLSession` with native `async/await`. Thread-safe: all mutable state is
/// protected via Swift's `actor` isolation through `@MainActor`-friendly design.
///
/// ```swift
/// let client = AgentumClient(baseURL: URL(string: "http://localhost:8080")!)
///
/// let agent = try await client.registerAgent(RegisterAgentRequest(
///     name:       "my-bot",
///     ownerEmail: "owner@example.com",
///     purpose:    "data processing"
/// ))
/// client.setToken(agent.sessionJwt)
///
/// let allowed = try await client.isAllowed(agentId: agent.agentId,
///                                          action:  "http.get",
///                                          resource: "https://api.example.com")
/// ```
public final class AgentumClient: @unchecked Sendable {

    private static let sdkVersion = "0.1.0"

    // MARK: - State (protected by internal lock for Sendable conformance)

    private let lock = NSLock()
    private var _token: String?
    private var _apiKey: String?

    // MARK: - Configuration

    private let baseURL: URL
    private let session: URLSession
    private let decoder: JSONDecoder
    private let encoder: JSONEncoder

    // MARK: - Init

    public init(baseURL: URL, session: URLSession = .shared, apiKey: String? = nil) {
        self.baseURL = baseURL
        self.session = session
        self._apiKey = apiKey

        decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase

        encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        encoder.outputFormatting = [.sortedKeys]
    }

    // MARK: - Auth

    /// Set the Bearer JWT used for authenticated API calls.
    public func setToken(_ token: String) {
        lock.withLock { _token = token }
    }

    /// Remove the Bearer JWT.
    public func clearToken() {
        lock.withLock { _token = nil }
    }

    /// Current Bearer token, or `nil` if not set.
    public var token: String? {
        lock.withLock { _token }
    }

    /// Set the API key for management API auth (X-API-Key header).
    public func setApiKey(_ key: String) {
        lock.withLock { _apiKey = key }
    }
    /// Remove the API key.
    public func clearApiKey() {
        lock.withLock { _apiKey = nil }
    }
    /// Current API key, or `nil` if not set.
    public var apiKey: String? {
        lock.withLock { _apiKey }
    }

    // MARK: - Internal helpers

    private func apiURL(_ path: String) -> URL {
        baseURL
            .appendingPathComponent("api")
            .appendingPathComponent("v1")
            .appendingPathComponent(path)
    }

    private func buildRequest(method: String, url: URL, body: Data? = nil) -> URLRequest {
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("agentum-swift-sdk/\(Self.sdkVersion)", forHTTPHeaderField: "User-Agent")
        if let token = lock.withLock({ _token }) {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        if let key = lock.withLock({ _apiKey }) {
            req.setValue(key, forHTTPHeaderField: "X-API-Key")
        }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return req
    }

    private func send<T: Decodable>(_ req: URLRequest) async throws -> T {
        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw AgentumError.networkError(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw AgentumError.networkError("Non-HTTP response")
        }

        if http.statusCode >= 200 && http.statusCode < 300 {
            do {
                return try decoder.decode(T.self, from: data)
            } catch {
                throw AgentumError.decodingError(error.localizedDescription)
            }
        }

        // Extract error message from body
        let bodyMsg = (try? JSONDecoder().decode([String: String].self, from: data))?["error"]
            ?? String(data: data, encoding: .utf8)
            ?? "HTTP \(http.statusCode)"

        switch http.statusCode {
        case 401: throw AgentumError.unauthorized(bodyMsg)
        case 403: throw AgentumError.forbidden(bodyMsg)
        case 404: throw AgentumError.notFound(bodyMsg)
        case 409: throw AgentumError.conflict(bodyMsg)
        default:  throw AgentumError.serverError(http.statusCode, bodyMsg)
        }
    }

    private func get<T: Decodable>(_ path: String, query: [String: String] = [:]) async throws -> T {
        var url = apiURL(path)
        if !query.isEmpty {
            var comps = URLComponents(url: url, resolvingAgainstBaseURL: false)!
            comps.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) }
            url = comps.url!
        }
        return try await send(buildRequest(method: "GET", url: url))
    }

    private func post<T: Decodable>(_ path: String, body: some Encodable) async throws -> T {
        let data = try encoder.encode(body)
        return try await send(buildRequest(method: "POST", url: apiURL(path), body: data))
    }

    private func postVoid(_ path: String, body: some Encodable) async throws {
        let data = try encoder.encode(body)
        let req  = buildRequest(method: "POST", url: apiURL(path), body: data)
        let (respData, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw AgentumError.networkError("Non-HTTP response")
        }
        guard http.statusCode >= 200, http.statusCode < 300 else {
            let bodyMsg = (try? JSONDecoder().decode([String: String].self, from: respData))?["error"]
                ?? String(data: respData, encoding: .utf8)
                ?? "HTTP \(http.statusCode)"
            switch http.statusCode {
            case 401: throw AgentumError.unauthorized(bodyMsg)
            case 403: throw AgentumError.forbidden(bodyMsg)
            case 404: throw AgentumError.notFound(bodyMsg)
            case 409: throw AgentumError.conflict(bodyMsg)
            default:  throw AgentumError.serverError(http.statusCode, bodyMsg)
            }
        }
    }

    private func put<T: Decodable>(_ path: String, body: some Encodable) async throws -> T {
        let data = try encoder.encode(body)
        return try await send(buildRequest(method: "PUT", url: apiURL(path), body: data))
    }

    private func deleteVoid(_ path: String) async throws {
        let req = buildRequest(method: "DELETE", url: apiURL(path))
        let (respData, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw AgentumError.networkError("Non-HTTP response")
        }
        guard http.statusCode >= 200, http.statusCode < 300 else {
            let bodyMsg = (try? JSONDecoder().decode([String: String].self, from: respData))?["error"]
                ?? String(data: respData, encoding: .utf8)
                ?? "HTTP \(http.statusCode)"
            switch http.statusCode {
            case 401: throw AgentumError.unauthorized(bodyMsg)
            case 403: throw AgentumError.forbidden(bodyMsg)
            case 404: throw AgentumError.notFound(bodyMsg)
            case 409: throw AgentumError.conflict(bodyMsg)
            default:  throw AgentumError.serverError(http.statusCode, bodyMsg)
            }
        }
    }

    // MARK: - Health

    /// Check that the Agentum API is reachable and healthy.
    public func health() async throws -> HealthResponse {
        let url = baseURL.appendingPathComponent("health")
        return try await send(buildRequest(method: "GET", url: url))
    }

    // MARK: - Agents

    /// Register a new agent. Returns agent details + an initial session JWT.
    public func registerAgent(_ request: RegisterAgentRequest) async throws -> RegisterAgentResponse {
        return try await post("agents", body: request)
    }

    /// Fetch a single agent by ID.
    public func getAgent(agentId: String) async throws -> Agent {
        return try await get("agents/\(agentId)")
    }

    /// List agents with optional filters.
    public func listAgents(
        status: String? = nil,
        team:   String? = nil,
        search: String? = nil,
        limit:  Int?    = nil,
        offset: Int?    = nil
    ) async throws -> [Agent] {
        var q: [String: String] = [:]
        if let v = status { q["status"] = v }
        if let v = team   { q["team"]   = v }
        if let v = search { q["search"] = v }
        if let v = limit  { q["limit"]  = "\(v)" }
        if let v = offset { q["offset"] = "\(v)" }

        // Handle both [] and {"agents":[]} response shapes
        if let list: [Agent] = try? await get("agents", query: q) {
            return list
        }
        struct Wrapped: Decodable { let agents: [Agent] }
        let wrapped: Wrapped = try await get("agents", query: q)
        return wrapped.agents
    }

    /// Update an agent's properties.
    public func updateAgent(agentId: String, request: UpdateAgentRequest) async throws -> Agent {
        return try await put("agents/\(agentId)", body: request)
    }

    /// Trigger the kill-switch: revoke all credentials and quarantine the agent.
    public func killAgent(agentId: String) async throws -> Agent {
        struct Empty: Encodable {}
        return try await post("agents/\(agentId)/kill", body: Empty())
    }

    // MARK: - Sessions

    /// List sessions with optional filters.
    public func listSessions(agentId: String? = nil, limit: Int? = nil) async throws -> [Session] {
        var q: [String: String] = [:]
        if let v = agentId { q["agent_id"] = v }
        if let v = limit   { q["limit"]    = "\(v)" }

        if let list: [Session] = try? await get("sessions", query: q) {
            return list
        }
        struct Wrapped: Decodable { let sessions: [Session] }
        let wrapped: Wrapped = try await get("sessions", query: q)
        return wrapped.sessions
    }

    /// Start a new session for the given agent.
    public func startSession(agentId: String) async throws -> Session {
        struct Body: Encodable { let agentId: String }
        return try await post("sessions", body: Body(agentId: agentId))
    }

    /// End an active session.
    public func endSession(sessionId: String) async throws {
        struct Empty: Encodable {}
        try await postVoid("sessions/\(sessionId)/end", body: Empty())
    }

    /// Fetch session details.
    public func getSession(sessionId: String) async throws -> Session {
        return try await get("sessions/\(sessionId)")
    }

    // MARK: - Policy

    /// Simulate a Cedar policy decision.
    public func simulatePolicy(agentId: String, action: String, resource: String) async throws -> PolicySimulateResponse {
        struct Body: Encodable { let agentId: String; let action: String; let resource: String }
        return try await post("policies/simulate", body: Body(agentId: agentId, action: action, resource: resource))
    }

    /// Return `true` if Cedar policy allows the action on the resource.
    public func isAllowed(agentId: String, action: String, resource: String) async throws -> Bool {
        let result = try await simulatePolicy(agentId: agentId, action: action, resource: resource)
        return result.outcome == "Allow"
    }

    // MARK: - Audit

    /// Fetch recent audit events.
    public func listAudit(limit: Int = 100, offset: Int? = nil, agentId: String? = nil) async throws -> [AuditEvent] {
        var q: [String: String] = ["limit": "\(limit)"]
        if let v = offset  { q["offset"]   = "\(v)" }
        if let v = agentId { q["agent_id"] = v }

        if let list: [AuditEvent] = try? await get("audit", query: q) {
            return list
        }
        struct Wrapped: Decodable { let events: [AuditEvent] }
        let wrapped: Wrapped = try await get("audit", query: q)
        return wrapped.events
    }

    /// Ingest a custom audit event. Best-effort — never throws.
    public func ingestAuditEvent(agentId: String, sessionId: String, eventType: String) async {
        struct Body: Encodable { let agentId: String; let sessionId: String; let eventType: String; let outcome: String }
        _ = try? await postVoid("audit/ingest",
            body: Body(agentId: agentId, sessionId: sessionId, eventType: eventType, outcome: "ok"))
    }

    // MARK: - Alerts

    /// List security alerts.
    public func listAlerts(severity: String? = nil, agentId: String? = nil, limit: Int? = nil) async throws -> [Alert] {
        var q: [String: String] = [:]
        if let v = severity { q["severity"] = v }
        if let v = agentId  { q["agent_id"] = v }
        if let v = limit    { q["limit"]    = "\(v)" }

        if let list: [Alert] = try? await get("alerts", query: q) {
            return list
        }
        struct Wrapped: Decodable { let alerts: [Alert] }
        let wrapped: Wrapped = try await get("alerts", query: q)
        return wrapped.alerts
    }

    /// Acknowledge an alert.
    public func ackAlert(alertId: String, ackedBy: String? = nil) async throws -> Alert {
        struct Body: Encodable { let ackedBy: String? }
        return try await post("alerts/\(alertId)/ack", body: Body(ackedBy: ackedBy))
    }

    // MARK: - Vault / Credentials

    /// Issue a short-lived vault credential for an agent and service.
    public func issueCredential(agentId: String, serviceName: String) async throws -> CredentialLease {
        struct Body: Encodable { let agentId: String; let serviceName: String }
        return try await post("vault/issue", body: Body(agentId: agentId, serviceName: serviceName))
    }

    /// Revoke a vault credential lease before its TTL expires.
    public func revokeCredential(leaseId: String) async throws {
        try await deleteVoid("vault/leases/\(leaseId)")
    }

    // MARK: - Shadow Agents

    /// List shadow (unregistered) agents detected by the gateway.
    public func listShadowAgents() async throws -> [ShadowAgent] {
        if let list: [ShadowAgent] = try? await get("shadow") {
            return list
        }
        struct Wrapped: Decodable { let shadowAgents: [ShadowAgent] }
        let wrapped: Wrapped = try await get("shadow")
        return wrapped.shadowAgents
    }

    /// Promote a shadow agent to a registered agent.
    public func promoteShadowAgent(shadowId: String) async throws -> Agent {
        struct Empty: Encodable {}
        return try await post("shadow/\(shadowId)/promote", body: Empty())
    }

    // MARK: - MCP Servers

    /// List registered MCP servers.
    public func listMcpServers() async throws -> [McpServer] {
        if let list: [McpServer] = try? await get("mcp/servers") {
            return list
        }
        struct Wrapped: Decodable { let servers: [McpServer] }
        let wrapped: Wrapped = try await get("mcp/servers")
        return wrapped.servers
    }

    /// Get a single MCP server by ID.
    public func getMcpServer(serverId: String) async throws -> McpServer {
        return try await get("mcp/servers/\(serverId)")
    }

    // MARK: - HITL

    /// List pending human-in-the-loop requests.
    public func listHitlRequests(status: String? = nil) async throws -> [HitlRequest] {
        var q: [String: String] = [:]
        if let v = status { q["status"] = v }

        if let list: [HitlRequest] = try? await get("hitl/requests", query: q) {
            return list
        }
        struct Wrapped: Decodable { let requests: [HitlRequest] }
        let wrapped: Wrapped = try await get("hitl/requests", query: q)
        return wrapped.requests
    }

    /// Fetch a single HITL request by ID.
    public func getHitlRequest(requestId: String) async throws -> HitlRequest {
        return try await get("hitl/requests/\(requestId)")
    }

    /// Approve or deny a HITL request.
    public func decideHitlRequest(requestId: String, decision: String, reason: String? = nil) async throws -> HitlDecisionResponse {
        let body = DecideHitlRequest(decision: decision, reason: reason)
        return try await post("hitl/requests/\(requestId)/decide", body: body)
    }

    // MARK: - Delegation

    /// Issue a delegation token allowing one agent to act on behalf of another.
    public func issueDelegation(agentId: String, delegateId: String, scope: [String]) async throws -> DelegationResponse {
        let body = IssueDelegationRequest(delegateId: delegateId, scope: scope)
        return try await post("agents/\(agentId)/delegate", body: body)
    }

    /// Verify a delegation token for the given agent.
    public func verifyDelegation(agentId: String, token: String) async throws -> DelegationVerifyResponse {
        return try await get("agents/\(agentId)/delegate/verify", query: ["token": token])
    }
}
