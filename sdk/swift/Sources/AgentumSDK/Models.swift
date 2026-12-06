import Foundation

// MARK: - Agent

public struct Agent: Codable, Sendable {
    public let agentId: String
    public let name: String
    public let ownerEmail: String
    public let ownerTeam: String?
    public let purpose: String
    public let framework: String
    public let declaredTools: [String]
    public let dataClasses: [String]
    public let trustLevel: String
    public let status: String
    public let version: Int
    public let createdAt: String
    public let updatedAt: String
    public let lastActive: String?
}

public struct RegisterAgentRequest: Codable, Sendable {
    public let name: String
    public let ownerEmail: String
    public let purpose: String
    public let framework: String
    public let declaredTools: [String]
    public let dataClasses: [String]
    public let ownerTeam: String?
    public let trustLevel: String?

    public init(
        name: String,
        ownerEmail: String,
        purpose: String,
        framework: String = "agentum-swift-sdk",
        declaredTools: [String] = [],
        dataClasses: [String] = [],
        ownerTeam: String? = nil,
        trustLevel: String? = nil
    ) {
        self.name          = name
        self.ownerEmail    = ownerEmail
        self.purpose       = purpose
        self.framework     = framework
        self.declaredTools = declaredTools
        self.dataClasses   = dataClasses
        self.ownerTeam     = ownerTeam
        self.trustLevel    = trustLevel
    }
}

public struct RegisterAgentResponse: Codable, Sendable {
    public let agentId: String
    public let name: String
    public let status: String
    public let publicKeyPem: String
    public let sessionJwt: String
}

public struct UpdateAgentRequest: Codable, Sendable {
    public let name: String?
    public let purpose: String?
    public let ownerTeam: String?
    public let trustLevel: String?
    public let declaredTools: [String]?
    public let dataClasses: [String]?

    public init(
        name: String? = nil,
        purpose: String? = nil,
        ownerTeam: String? = nil,
        trustLevel: String? = nil,
        declaredTools: [String]? = nil,
        dataClasses: [String]? = nil
    ) {
        self.name          = name
        self.purpose       = purpose
        self.ownerTeam     = ownerTeam
        self.trustLevel    = trustLevel
        self.declaredTools = declaredTools
        self.dataClasses   = dataClasses
    }
}

// MARK: - Session

public struct Session: Codable, Sendable {
    public let sessionId: String
    public let agentId: String
    public let jwt: String
    public let startedAt: String
    public let endedAt: String?
    public let status: String
}

// MARK: - Policy

public struct PolicySimulateResponse: Codable, Sendable {
    public let outcome: String
    public let ruleId: String?
    public let reason: String?
}

// MARK: - Audit

public struct AuditEvent: Codable, Sendable {
    public let eventId: String
    public let eventType: String
    public let ts: String
    public let agentId: String?
    public let sessionId: String?
    public let outcome: String?
    public let riskScore: Double
}

// MARK: - Alerts

public struct Alert: Codable, Sendable {
    public let alertId: String
    public let ts: String
    public let agentId: String?
    public let alertType: String
    public let severity: String
    public let title: String
    public let acked: Bool
    public let ackedBy: String?
}

// MARK: - Vault

public struct CredentialLease: Codable, Sendable {
    public let leaseId: String
    public let agentId: String
    public let serviceName: String
    public let value: String
    public let expiresAt: String
}

// MARK: - Shadow Agents

public struct ShadowAgent: Codable, Sendable {
    public let shadowId: String
    public let sourceIp: String?
    public let detectedFramework: String?
    public let endpoint: String?
    public let firstSeen: String
    public let lastSeen: String
    public let requestCount: Int
    public let promoted: Bool
}

// MARK: - MCP Servers

public struct McpServer: Codable, Sendable {
    public let serverId: String
    public let name: String
    public let url: String
    public let status: String
    public let registeredAt: String?
}

// MARK: - Health

public struct HealthResponse: Codable, Sendable {
    public let status: String
    public let version: String?
}

// MARK: - HITL

public struct HitlRequest: Codable, Sendable {
    public let requestId: String
    public let agentId: String
    public let sessionId: String?
    public let action: String
    public let resource: String
    public let reason: String?
    public let status: String
    public let createdAt: String
}

public struct DecideHitlRequest: Codable, Sendable {
    public let decision: String
    public let reason: String?

    public init(decision: String, reason: String? = nil) {
        self.decision = decision
        self.reason   = reason
    }
}

public struct HitlDecisionResponse: Codable, Sendable {
    public let requestId: String
    public let status: String
    public let decision: String?
}

// MARK: - Delegation

public struct IssueDelegationRequest: Codable, Sendable {
    public let delegateId: String
    public let scope: [String]

    public init(delegateId: String, scope: [String]) {
        self.delegateId = delegateId
        self.scope      = scope
    }
}

public struct DelegationResponse: Codable, Sendable {
    public let delegationToken: String
    public let expiresAt: String
}

public struct DelegationVerifyResponse: Codable, Sendable {
    public let valid: Bool
    public let agentId: String?
    public let delegateId: String?
    public let scope: [String]?
}
