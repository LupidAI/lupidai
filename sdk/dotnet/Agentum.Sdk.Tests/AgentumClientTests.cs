using System.Net;
using System.Text;
using System.Text.Json;

namespace Agentum.Sdk.Tests;

/// <summary>
/// Fake <see cref="HttpMessageHandler"/> that returns a preset response for every request.
/// </summary>
internal sealed class FakeHandler : HttpMessageHandler
{
    private readonly HttpStatusCode  _status;
    private readonly string          _body;

    public HttpRequestMessage? LastRequest { get; private set; }

    public FakeHandler(HttpStatusCode status, string body)
    {
        _status = status;
        _body   = body;
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken ct)
    {
        LastRequest = request;
        var resp = new HttpResponseMessage(_status)
        {
            Content = new StringContent(_body, Encoding.UTF8, "application/json"),
        };
        return Task.FromResult(resp);
    }
}

/// <summary>
/// Helper to build an <see cref="AgentumClient"/> wired to a <see cref="FakeHandler"/>.
/// </summary>
internal static class ClientFactory
{
    public static (AgentumClient client, FakeHandler handler) Create(
        HttpStatusCode status, string body, string token = "test-token")
    {
        var handler = new FakeHandler(status, body);
        var http    = new HttpClient(handler);
        var client  = new AgentumClient(http, "http://localhost:8080");
        if (!string.IsNullOrEmpty(token)) client.SetToken(token);
        return (client, handler);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Health
// ─────────────────────────────────────────────────────────────────────────────

public class HealthTests
{
    [Fact]
    public async Task HealthAsync_ReturnsStatus()
    {
        var json = """{"status":"ok","version":"0.5.0"}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.HealthAsync();

        Assert.Equal("ok", result.Status);
        Assert.Equal("0.5.0", result.Version);
    }

    [Fact]
    public async Task HealthAsync_HitsHealthEndpoint()
    {
        var json = """{"status":"ok","version":"0.1.0"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json);

        await client.HealthAsync();

        Assert.Equal("/health", handler.LastRequest!.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Auth
// ─────────────────────────────────────────────────────────────────────────────

public class AuthTests
{
    [Fact]
    public async Task SetToken_AddsAuthorizationHeader()
    {
        var json = """{"agent_id":"a1","name":"bot","status":"active","session_jwt":"tok"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json, token: "");
        client.SetToken("my-secret-jwt");

        await client.GetAgentAsync("a1");

        Assert.Equal("Bearer my-secret-jwt",
            handler.LastRequest!.Headers.Authorization!.ToString());
    }

    [Fact]
    public async Task ClearToken_RemovesAuthorizationHeader()
    {
        var json = """{"agent_id":"a1","name":"bot","status":"active","session_jwt":"tok"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json, token: "initial");
        client.ClearToken();

        await client.GetAgentAsync("a1");

        Assert.Null(handler.LastRequest!.Headers.Authorization);
    }

    [Fact]
    public void Token_ReflectsSetValue()
    {
        var handler = new FakeHandler(HttpStatusCode.OK, "{}");
        var client  = new AgentumClient(new HttpClient(handler), "http://localhost");
        client.SetToken("abc123");

        Assert.Equal("abc123", client.Token);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Agents
// ─────────────────────────────────────────────────────────────────────────────

public class AgentTests
{
    private const string AgentJson = """
        {"agent_id":"ag1","name":"test-bot","status":"active","session_jwt":"jwt1"}
        """;

    [Fact]
    public async Task RegisterAgentAsync_ReturnsResponse()
    {
        var json = """{"agent_id":"ag1","name":"test-bot","status":"active","session_jwt":"jwt1","public_key_pem":"pem"}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.Created, json);

        var result = await client.RegisterAgentAsync(new RegisterAgentRequest
        {
            Name       = "test-bot",
            OwnerEmail = "owner@example.com",
            Purpose    = "testing",
        });

        Assert.Equal("ag1", result.AgentId);
        Assert.Equal("jwt1", result.SessionJwt);
    }

    [Fact]
    public async Task RegisterAgentAsync_PostsToAgentsEndpoint()
    {
        var json = """{"agent_id":"ag1","name":"bot","status":"active","session_jwt":"t"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.Created, json);

        await client.RegisterAgentAsync(new RegisterAgentRequest
        {
            Name = "bot", OwnerEmail = "e@e.com", Purpose = "p",
        });

        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Contains("/api/v1/agents", handler.LastRequest.RequestUri!.PathAndQuery);
    }

    [Fact]
    public async Task GetAgentAsync_ReturnsAgent()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, AgentJson);

        var result = await client.GetAgentAsync("ag1");

        Assert.Equal("ag1",      result.AgentId);
        Assert.Equal("test-bot", result.Name);
        Assert.Equal("active",   result.Status);
    }

    [Fact]
    public async Task ListAgentsAsync_HandlesArrayShape()
    {
        var json = """[{"agent_id":"a1","name":"bot1","status":"active","session_jwt":"t"},{"agent_id":"a2","name":"bot2","status":"active","session_jwt":"t"}]""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListAgentsAsync();

        Assert.Equal(2, result.Count);
        Assert.Equal("a1", result[0].AgentId);
    }

    [Fact]
    public async Task ListAgentsAsync_HandlesObjectShape()
    {
        var json = """{"agents":[{"agent_id":"a1","name":"bot1","status":"active","session_jwt":"t"}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListAgentsAsync();

        Assert.Single(result);
        Assert.Equal("a1", result[0].AgentId);
    }

    [Fact]
    public async Task KillAgentAsync_PostsToKillEndpoint()
    {
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, AgentJson);

        await client.KillAgentAsync("ag1");

        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Contains("agents/ag1/kill", handler.LastRequest.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Sessions
// ─────────────────────────────────────────────────────────────────────────────

public class SessionTests
{
    private const string SessionJson = """
        {"session_id":"s1","agent_id":"ag1","jwt":"jwt1","started_at":"2024-01-01T00:00:00Z"}
        """;

    [Fact]
    public async Task StartSessionAsync_ReturnsSession()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.Created, SessionJson);

        var result = await client.StartSessionAsync("ag1");

        Assert.Equal("s1",  result.SessionId);
        Assert.Equal("ag1", result.AgentId);
    }

    [Fact]
    public async Task EndSessionAsync_PostsToEndEndpoint()
    {
        var (client, handler) = ClientFactory.Create(HttpStatusCode.NoContent, "");

        await client.EndSessionAsync("s1");

        Assert.Contains("sessions/s1/end", handler.LastRequest!.RequestUri!.PathAndQuery);
    }

    [Fact]
    public async Task GetSessionAsync_ReturnsSession()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, SessionJson);

        var result = await client.GetSessionAsync("s1");

        Assert.Equal("s1", result.SessionId);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy
// ─────────────────────────────────────────────────────────────────────────────

public class PolicyTests
{
    [Fact]
    public async Task SimulatePolicyAsync_ReturnsOutcome()
    {
        var json = """{"outcome":"Allow","rule_id":"r1","reason":"default allow"}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.SimulatePolicyAsync("ag1", "http.get", "https://api.example.com");

        Assert.Equal("Allow", result.Outcome);
        Assert.Equal("r1",    result.RuleId);
    }

    [Fact]
    public async Task IsAllowedAsync_ReturnsTrueWhenAllow()
    {
        var json = """{"outcome":"Allow"}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var allowed = await client.IsAllowedAsync("ag1", "http.get", "https://api.example.com");

        Assert.True(allowed);
    }

    [Fact]
    public async Task IsAllowedAsync_ReturnsFalseWhenDeny()
    {
        var json = """{"outcome":"Deny","reason":"policy violation"}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var allowed = await client.IsAllowedAsync("ag1", "http.delete", "https://api.example.com");

        Assert.False(allowed);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit
// ─────────────────────────────────────────────────────────────────────────────

public class AuditTests
{
    [Fact]
    public async Task ListAuditAsync_ReturnsEvents()
    {
        var json = """[{"event_id":"e1","agent_id":"ag1","event_type":"http.get","outcome":"allow","ts":"2024-01-01T00:00:00Z"}]""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListAuditAsync();

        Assert.Single(result);
        Assert.Equal("e1", result[0].EventId);
    }

    [Fact]
    public async Task ListAuditAsync_UnwrapsObjectShape()
    {
        var json = """{"events":[{"event_id":"e1","agent_id":"ag1","event_type":"http.get","outcome":"allow","ts":"2024-01-01T00:00:00Z"}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListAuditAsync();

        Assert.Single(result);
        Assert.Equal("e1", result[0].EventId);
    }

    [Fact]
    public async Task IngestAuditEventAsync_NeverThrows()
    {
        // Even on server error, IngestAuditEvent must swallow silently
        var (client, _) = ClientFactory.Create(HttpStatusCode.InternalServerError, """{"error":"boom"}""");

        var ex = await Record.ExceptionAsync(() =>
            client.IngestAuditEventAsync("ag1", "s1", "custom.event"));

        Assert.Null(ex);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Alerts
// ─────────────────────────────────────────────────────────────────────────────

public class AlertTests
{
    private const string AlertsJson = """
        [{"alert_id":"al1","agent_id":"ag1","title":"Anomaly","severity":"high","acked":false}]
        """;

    [Fact]
    public async Task ListAlertsAsync_ReturnsAlerts()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, AlertsJson);

        var result = await client.ListAlertsAsync();

        Assert.Single(result);
        Assert.Equal("al1",    result[0].AlertId);
        Assert.Equal("Anomaly", result[0].Title);
    }

    [Fact]
    public async Task ListAlertsAsync_UnwrapsObjectShape()
    {
        var json = """{"alerts":[{"alert_id":"al1","agent_id":"ag1","title":"Anomaly","severity":"high","acked":false}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListAlertsAsync();

        Assert.Single(result);
        Assert.Equal("al1", result[0].AlertId);
    }

    [Fact]
    public async Task AckAlertAsync_PostsToAckEndpoint()
    {
        var json = """{"alert_id":"al1","agent_id":"ag1","title":"Anomaly","severity":"high","acked":true}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.AckAlertAsync("al1", "operator@example.com");

        Assert.Contains("alerts/al1/ack", handler.LastRequest!.RequestUri!.PathAndQuery);
        Assert.True(result.Acked);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Vault / Credentials
// ─────────────────────────────────────────────────────────────────────────────

public class VaultTests
{
    [Fact]
    public async Task IssueCredentialAsync_ReturnsLease()
    {
        var json = """{"lease_id":"l1","agent_id":"ag1","service_name":"stripe","value":"sk_test_123","expires_at":"2024-01-01T01:00:00Z"}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.Created, json);

        var result = await client.IssueCredentialAsync("ag1", "stripe");

        Assert.Equal("l1",          result.LeaseId);
        Assert.Equal("sk_test_123", result.Value);
    }

    [Fact]
    public async Task RevokeCredentialAsync_DeletesVaultLease()
    {
        var (client, handler) = ClientFactory.Create(HttpStatusCode.NoContent, "");

        await client.RevokeCredentialAsync("l1");

        Assert.Equal(HttpMethod.Delete, handler.LastRequest!.Method);
        Assert.Contains("vault/leases/l1", handler.LastRequest.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Shadow Agents
// ─────────────────────────────────────────────────────────────────────────────

public class ShadowAgentTests
{
    [Fact]
    public async Task ListShadowAgentsAsync_ReturnsList()
    {
        var json = """[{"shadow_id":"sh1","source_ip":"10.0.0.1","detected_framework":"langchain","first_seen":"2024-01-01T00:00:00Z","last_seen":"2024-01-01T00:00:00Z","request_count":5,"promoted":false}]""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListShadowAgentsAsync();

        Assert.Single(result);
        Assert.Equal("sh1",       result[0].ShadowId);
        Assert.Equal("langchain", result[0].DetectedFramework);
    }

    [Fact]
    public async Task ListShadowAgentsAsync_UnwrapsObjectShape()
    {
        var json = """{"shadow_agents":[{"shadow_id":"sh1","source_ip":"10.0.0.1","detected_framework":"langchain","first_seen":"2024-01-01T00:00:00Z","last_seen":"2024-01-01T00:00:00Z","request_count":5,"promoted":false}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListShadowAgentsAsync();

        Assert.Single(result);
        Assert.Equal("sh1", result[0].ShadowId);
    }

    [Fact]
    public async Task ListShadowAgentsAsync_UsesCorrectPath()
    {
        var json = """[{"shadow_id":"sh1","source_ip":"10.0.0.1","request_count":1,"promoted":false}]""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json);

        await client.ListShadowAgentsAsync();

        Assert.Contains("/api/v1/shadow", handler.LastRequest!.RequestUri!.PathAndQuery);
        Assert.DoesNotContain("agents/shadow", handler.LastRequest.RequestUri.PathAndQuery);
    }

    [Fact]
    public async Task PromoteShadowAgentAsync_PostsToPromotePath()
    {
        var agentJson = """{"agent_id":"ag1","name":"promoted","status":"active"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, agentJson);

        await client.PromoteShadowAgentAsync("sh1");

        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Contains("shadow/sh1/promote", handler.LastRequest.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// HITL
// ─────────────────────────────────────────────────────────────────────────────

public class HitlTests
{
    private const string HitlRequestJson = """
        {"request_id":"hr1","agent_id":"ag1","action":"delete","resource":"db","status":"pending"}
        """;

    [Fact]
    public async Task ListHitlRequestsAsync_ReturnsList()
    {
        var json = $"[{HitlRequestJson}]";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListHitlRequestsAsync();

        Assert.Single(result);
        Assert.Equal("hr1", result[0].RequestId);
        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Contains("hitl/requests", handler.LastRequest.RequestUri!.PathAndQuery);
    }

    [Fact]
    public async Task ListHitlRequestsAsync_UnwrapsObjectShape()
    {
        var json = $$"""{"requests":[{{HitlRequestJson}}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListHitlRequestsAsync();

        Assert.Single(result);
        Assert.Equal("hr1", result[0].RequestId);
    }

    [Fact]
    public async Task GetHitlRequestAsync_ReturnsRequest()
    {
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, HitlRequestJson);

        var result = await client.GetHitlRequestAsync("hr1");

        Assert.Equal("hr1", result.RequestId);
        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Contains("hitl/requests/hr1", handler.LastRequest.RequestUri!.PathAndQuery);
    }

    [Fact]
    public async Task DecideHitlRequestAsync_PostsDecision()
    {
        var decided = """{"request_id":"hr1","agent_id":"ag1","action":"delete","resource":"db","status":"decided","decision":"approve"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, decided);

        var result = await client.DecideHitlRequestAsync("hr1", "approve", "looks good");

        Assert.Equal("approve", result.Decision);
        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Contains("hitl/requests/hr1/decide", handler.LastRequest.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Delegation
// ─────────────────────────────────────────────────────────────────────────────

public class DelegationTests
{
    private const string DelegationJson = """
        {"token":"del.tok.en","agent_id":"ag1","delegate_id":"ag2","scope":"read","expires_at":"2024-12-31T00:00:00Z"}
        """;

    [Fact]
    public async Task IssueDelegationAsync_PostsToAgentDelegatePath()
    {
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, DelegationJson);

        var result = await client.IssueDelegationAsync("ag1", "ag2", "read");

        Assert.Equal("del.tok.en", result.Token);
        Assert.Equal(HttpMethod.Post, handler.LastRequest!.Method);
        Assert.Contains("agents/ag1/delegate", handler.LastRequest.RequestUri!.PathAndQuery);
    }

    [Fact]
    public async Task VerifyDelegationAsync_GetsAgentDelegateVerify()
    {
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, DelegationJson);

        var result = await client.VerifyDelegationAsync("ag1", "del.tok.en");

        Assert.Equal("del.tok.en", result.Token);
        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Contains("agents/ag1/delegate/verify", handler.LastRequest.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Sessions (list)
// ─────────────────────────────────────────────────────────────────────────────

public class SessionListTests
{
    [Fact]
    public async Task ListSessionsAsync_ReturnsList()
    {
        var json = """[{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01T00:00:00Z"}]""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListSessionsAsync();

        Assert.Single(result);
        Assert.Equal("s1", result[0].SessionId);
        Assert.Equal(HttpMethod.Get, handler.LastRequest!.Method);
        Assert.Contains("/api/v1/sessions", handler.LastRequest.RequestUri!.PathAndQuery);
    }

    [Fact]
    public async Task ListSessionsAsync_UnwrapsObjectShape()
    {
        var json = """{"sessions":[{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01T00:00:00Z"}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListSessionsAsync();

        Assert.Single(result);
        Assert.Equal("s1", result[0].SessionId);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Update Agent (PUT)
// ─────────────────────────────────────────────────────────────────────────────

public class UpdateAgentTests
{
    [Fact]
    public async Task UpdateAgentAsync_UsesPutMethod()
    {
        var agentJson = """{"agent_id":"ag1","name":"updated","status":"active"}""";
        var (client, handler) = ClientFactory.Create(HttpStatusCode.OK, agentJson);

        await client.UpdateAgentAsync("ag1", new { name = "updated" });

        Assert.Equal(HttpMethod.Put, handler.LastRequest!.Method);
        Assert.Contains("agents/ag1", handler.LastRequest.RequestUri!.PathAndQuery);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// MCP Servers
// ─────────────────────────────────────────────────────────────────────────────

public class McpServerTests
{
    [Fact]
    public async Task ListMcpServersAsync_ReturnsList()
    {
        var json = """[{"server_id":"sv1","name":"filesystem","url":"stdio://fs","status":"active"}]""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListMcpServersAsync();

        Assert.Single(result);
        Assert.Equal("sv1",        result[0].ServerId);
        Assert.Equal("filesystem", result[0].Name);
    }

    [Fact]
    public async Task ListMcpServersAsync_UnwrapsObjectShape()
    {
        var json = """{"servers":[{"server_id":"sv1","name":"filesystem","url":"stdio://fs","status":"active"}]}""";
        var (client, _) = ClientFactory.Create(HttpStatusCode.OK, json);

        var result = await client.ListMcpServersAsync();

        Assert.Single(result);
        Assert.Equal("sv1", result[0].ServerId);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Error handling
// ─────────────────────────────────────────────────────────────────────────────

public class ErrorHandlingTests
{
    [Fact]
    public async Task Throws_AgentumNotFoundException_On404()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.NotFound, """{"error":"agent not found"}""");

        await Assert.ThrowsAsync<AgentumNotFoundException>(() =>
            client.GetAgentAsync("missing"));
    }

    [Fact]
    public async Task Throws_AgentumUnauthorizedException_On401()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.Unauthorized, """{"error":"unauthorized"}""");

        await Assert.ThrowsAsync<AgentumUnauthorizedException>(() =>
            client.GetAgentAsync("ag1"));
    }

    [Fact]
    public async Task Throws_AgentumForbiddenException_On403()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.Forbidden, """{"error":"forbidden"}""");

        await Assert.ThrowsAsync<AgentumForbiddenException>(() =>
            client.GetAgentAsync("ag1"));
    }

    [Fact]
    public async Task Throws_AgentumConflictException_On409()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.Conflict, """{"error":"conflict"}""");

        await Assert.ThrowsAsync<AgentumConflictException>(() =>
            client.RegisterAgentAsync(new RegisterAgentRequest
            {
                Name = "dup", OwnerEmail = "e@e.com", Purpose = "p",
            }));
    }

    [Fact]
    public async Task Throws_AgentumException_On500()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.InternalServerError, """{"error":"server error"}""");

        await Assert.ThrowsAsync<AgentumException>(() =>
            client.GetAgentAsync("ag1"));
    }

    [Fact]
    public async Task ExceptionMessage_ExtractsErrorField()
    {
        var (client, _) = ClientFactory.Create(HttpStatusCode.NotFound, """{"error":"specific message"}""");

        var ex = await Assert.ThrowsAsync<AgentumNotFoundException>(() =>
            client.GetAgentAsync("ag1"));

        Assert.Contains("specific message", ex.Message);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Dispose
// ─────────────────────────────────────────────────────────────────────────────

public class DisposeTests
{
    [Fact]
    public void Dispose_DoesNotThrow_WhenOwnsHttpClient()
    {
        var client = new AgentumClient("http://localhost:8080");
        var ex = Record.Exception(() => client.Dispose());
        Assert.Null(ex);
    }

    [Fact]
    public void Dispose_DoesNotThrow_WhenInjectedHttpClient()
    {
        var handler = new FakeHandler(HttpStatusCode.OK, "{}");
        var http    = new HttpClient(handler);
        var client  = new AgentumClient(http, "http://localhost:8080");
        var ex = Record.Exception(() => client.Dispose());
        Assert.Null(ex);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// API Key
// ─────────────────────────────────────────────────────────────────────────────

internal sealed class CapturingHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _handler;
    public CapturingHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) => _handler = handler;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        => Task.FromResult(_handler(request));
}

public class ApiKeyTests
{
    [Fact]
    public async Task ApiKey_IsSentAsHeader_WhenSet()
    {
        string? capturedApiKey = null;
        var handler = new CapturingHandler(req =>
        {
            capturedApiKey = req.Headers.Contains("X-API-Key")
                ? req.Headers.GetValues("X-API-Key").FirstOrDefault()
                : null;
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent("[]", System.Text.Encoding.UTF8, "application/json"),
            };
        });
        var http   = new HttpClient(handler);
        var client = new AgentumClient(http, "http://localhost:7071");
        client.ApiKey = "sk-test-key";

        await client.ListAgentsAsync();

        Assert.Equal("sk-test-key", capturedApiKey);
    }

    [Fact]
    public async Task ApiKey_AndToken_BothSentWhenSet()
    {
        string? capturedApiKey = null;
        string? capturedAuth   = null;
        var handler = new CapturingHandler(req =>
        {
            capturedApiKey = req.Headers.Contains("X-API-Key")
                ? req.Headers.GetValues("X-API-Key").FirstOrDefault()
                : null;
            capturedAuth = req.Headers.Authorization?.ToString();
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent("[]", System.Text.Encoding.UTF8, "application/json"),
            };
        });
        var http   = new HttpClient(handler);
        var client = new AgentumClient(http, "http://localhost:7071");
        client.ApiKey = "sk-mgmt";
        client.SetToken("bearer-jwt");

        await client.ListAgentsAsync();

        Assert.Equal("sk-mgmt",           capturedApiKey);
        Assert.Equal("Bearer bearer-jwt", capturedAuth);
    }
}
