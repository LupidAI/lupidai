using System.Text.Json.Serialization;

namespace Agentum.Sdk;

// ── Agent ─────────────────────────────────────────────────────────────────────

public record RegisterAgentRequest
{
    [JsonPropertyName("name")]           public required string Name { get; init; }
    [JsonPropertyName("owner_email")]    public required string OwnerEmail { get; init; }
    [JsonPropertyName("purpose")]        public required string Purpose { get; init; }
    [JsonPropertyName("owner_team")]     public string? OwnerTeam { get; init; }
    [JsonPropertyName("framework")]      public string Framework { get; init; } = "agentum-dotnet-sdk";
    [JsonPropertyName("declared_tools")] public IReadOnlyList<string> DeclaredTools { get; init; } = [];
    [JsonPropertyName("data_classes")]   public IReadOnlyList<string> DataClasses { get; init; } = [];
    [JsonPropertyName("trust_level")]    public string? TrustLevel { get; init; }
}

public record RegisterAgentResponse
{
    [JsonPropertyName("agent_id")]       public string AgentId { get; init; } = "";
    [JsonPropertyName("name")]           public string Name { get; init; } = "";
    [JsonPropertyName("status")]         public string Status { get; init; } = "";
    [JsonPropertyName("public_key_pem")] public string PublicKeyPem { get; init; } = "";
    [JsonPropertyName("session_jwt")]    public string SessionJwt { get; init; } = "";
}

public record Agent
{
    [JsonPropertyName("agent_id")]       public string AgentId { get; init; } = "";
    [JsonPropertyName("name")]           public string Name { get; init; } = "";
    [JsonPropertyName("owner_email")]    public string OwnerEmail { get; init; } = "";
    [JsonPropertyName("owner_team")]     public string? OwnerTeam { get; init; }
    [JsonPropertyName("purpose")]        public string Purpose { get; init; } = "";
    [JsonPropertyName("framework")]      public string Framework { get; init; } = "";
    [JsonPropertyName("declared_tools")] public IReadOnlyList<string> DeclaredTools { get; init; } = [];
    [JsonPropertyName("data_classes")]   public IReadOnlyList<string> DataClasses { get; init; } = [];
    [JsonPropertyName("trust_level")]    public string TrustLevel { get; init; } = "medium";
    [JsonPropertyName("status")]         public string Status { get; init; } = "";
    [JsonPropertyName("version")]        public int Version { get; init; }
    [JsonPropertyName("created_at")]     public DateTimeOffset CreatedAt { get; init; }
    [JsonPropertyName("updated_at")]     public DateTimeOffset UpdatedAt { get; init; }
    [JsonPropertyName("last_active")]    public DateTimeOffset? LastActive { get; init; }
}

// ── Sessions ──────────────────────────────────────────────────────────────────

public record Session
{
    [JsonPropertyName("session_id")]  public string SessionId { get; init; } = "";
    [JsonPropertyName("agent_id")]    public string AgentId { get; init; } = "";
    [JsonPropertyName("jwt")]         public string Jwt { get; init; } = "";
    [JsonPropertyName("started_at")]  public DateTimeOffset StartedAt { get; init; }
    [JsonPropertyName("ended_at")]    public DateTimeOffset? EndedAt { get; init; }
    [JsonPropertyName("status")]      public string Status { get; init; } = "";
}

// ── Policy ────────────────────────────────────────────────────────────────────

public record PolicySimulateResponse
{
    [JsonPropertyName("outcome")]  public string Outcome { get; init; } = "";
    [JsonPropertyName("rule_id")] public string? RuleId { get; init; }
    [JsonPropertyName("reason")]  public string? Reason { get; init; }
}

// ── Audit ─────────────────────────────────────────────────────────────────────

public record AuditEvent
{
    [JsonPropertyName("event_id")]   public string EventId { get; init; } = "";
    [JsonPropertyName("event_type")] public string EventType { get; init; } = "";
    [JsonPropertyName("ts")]         public DateTimeOffset Ts { get; init; }
    [JsonPropertyName("agent_id")]   public string? AgentId { get; init; }
    [JsonPropertyName("outcome")]    public string? Outcome { get; init; }
    [JsonPropertyName("risk_score")] public double RiskScore { get; init; }
}

// ── Alerts ────────────────────────────────────────────────────────────────────

public record Alert
{
    [JsonPropertyName("alert_id")]   public string AlertId { get; init; } = "";
    [JsonPropertyName("ts")]         public DateTimeOffset Ts { get; init; }
    [JsonPropertyName("agent_id")]   public string? AgentId { get; init; }
    [JsonPropertyName("alert_type")] public string AlertType { get; init; } = "";
    [JsonPropertyName("severity")]   public string Severity { get; init; } = "";
    [JsonPropertyName("title")]      public string Title { get; init; } = "";
    [JsonPropertyName("acked")]      public bool Acked { get; init; }
    [JsonPropertyName("acked_by")]   public string? AckedBy { get; init; }
}

// ── Vault / Credentials ───────────────────────────────────────────────────────

public record CredentialLease
{
    [JsonPropertyName("lease_id")]     public string LeaseId { get; init; } = "";
    [JsonPropertyName("agent_id")]     public string AgentId { get; init; } = "";
    [JsonPropertyName("service_name")] public string ServiceName { get; init; } = "";
    [JsonPropertyName("value")]        public string Value { get; init; } = "";
    [JsonPropertyName("expires_at")]   public DateTimeOffset ExpiresAt { get; init; }
}

// ── Shadow Agents ─────────────────────────────────────────────────────────────

public record ShadowAgent
{
    [JsonPropertyName("shadow_id")]           public string ShadowId { get; init; } = "";
    [JsonPropertyName("source_ip")]           public string? SourceIp { get; init; }
    [JsonPropertyName("detected_framework")]  public string? DetectedFramework { get; init; }
    [JsonPropertyName("endpoint")]            public string? Endpoint { get; init; }
    [JsonPropertyName("request_count")]       public int RequestCount { get; init; }
    [JsonPropertyName("promoted")]            public bool Promoted { get; init; }
}

// ── MCP Servers ───────────────────────────────────────────────────────────────

public record McpServer
{
    [JsonPropertyName("server_id")]  public string ServerId { get; init; } = "";
    [JsonPropertyName("name")]       public string Name { get; init; } = "";
    [JsonPropertyName("url")]        public string Url { get; init; } = "";
    [JsonPropertyName("status")]     public string Status { get; init; } = "";
}

// ── HITL ──────────────────────────────────────────────────────────────────────

public record HitlRequest
{
    [JsonPropertyName("request_id")]  public string RequestId { get; init; } = "";
    [JsonPropertyName("agent_id")]    public string? AgentId { get; init; }
    [JsonPropertyName("session_id")]  public string? SessionId { get; init; }
    [JsonPropertyName("action")]      public string Action { get; init; } = "";
    [JsonPropertyName("resource")]    public string Resource { get; init; } = "";
    [JsonPropertyName("reason")]      public string? Reason { get; init; }
    [JsonPropertyName("status")]      public string Status { get; init; } = "";
    [JsonPropertyName("decision")]    public string? Decision { get; init; }
    [JsonPropertyName("decided_by")]  public string? DecidedBy { get; init; }
    [JsonPropertyName("created_at")]  public DateTimeOffset CreatedAt { get; init; }
    [JsonPropertyName("decided_at")]  public DateTimeOffset? DecidedAt { get; init; }
}

// ── Delegation ────────────────────────────────────────────────────────────────

public record DelegationToken
{
    [JsonPropertyName("token")]       public string Token { get; init; } = "";
    [JsonPropertyName("agent_id")]    public string AgentId { get; init; } = "";
    [JsonPropertyName("delegate_id")] public string DelegateId { get; init; } = "";
    [JsonPropertyName("scope")]       public string Scope { get; init; } = "";
    [JsonPropertyName("expires_at")]  public DateTimeOffset? ExpiresAt { get; init; }
}

// ── Health ────────────────────────────────────────────────────────────────────

public record HealthResponse
{
    [JsonPropertyName("status")]  public string Status { get; init; } = "";
    [JsonPropertyName("version")] public string? Version { get; init; }
}
