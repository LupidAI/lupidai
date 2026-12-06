using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Web;

namespace Agentum.Sdk;

/// <summary>
/// Agentum API client for .NET.
///
/// <para>All API methods are async and return Task&lt;T&gt;. The client wraps
/// <see cref="HttpClient"/> and is safe to share across threads.</para>
///
/// <example>
/// <code>
/// var client = new AgentumClient("http://localhost:7071");
///
/// var agent = await client.RegisterAgentAsync(new RegisterAgentRequest
/// {
///     Name       = "my-bot",
///     OwnerEmail = "owner@example.com",
///     Purpose    = "data processing",
/// });
/// client.SetToken(agent.SessionJwt);
///
/// bool allowed = await client.IsAllowedAsync(agent.AgentId, "http.get", "https://api.example.com");
/// </code>
/// </example>
/// </summary>
public sealed class AgentumClient : IDisposable
{
    private const string SdkVersion = "0.1.0";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive  = true,
        DefaultIgnoreCondition       = JsonIgnoreCondition.WhenWritingNull,
        Converters                   = { new JsonStringEnumConverter() },
    };

    private readonly HttpClient _http;
    private readonly bool       _ownsHttpClient;
    private readonly string     _baseUrl;
    private string?              _token;
    private string?              _apiKey;

    // ── Constructors ──────────────────────────────────────────────────────────

    /// <summary>Create a client using an injected <see cref="HttpClient"/> (IHttpClientFactory pattern).</summary>
    public AgentumClient(HttpClient httpClient, string baseUrl)
    {
        _http           = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _baseUrl        = baseUrl.TrimEnd('/');
        _ownsHttpClient = false;
        ConfigureHttpClient();
    }

    /// <summary>Create a client that manages its own <see cref="HttpClient"/>.</summary>
    public AgentumClient(string baseUrl, TimeSpan? timeout = null)
    {
        _baseUrl        = baseUrl.TrimEnd('/');
        _ownsHttpClient = true;
        _http           = new HttpClient { Timeout = timeout ?? TimeSpan.FromSeconds(15) };
        ConfigureHttpClient();
    }

    private void ConfigureHttpClient()
    {
        _http.DefaultRequestHeaders.Accept.Clear();
        _http.DefaultRequestHeaders.Accept.Add(
            new MediaTypeWithQualityHeaderValue("application/json"));
        _http.DefaultRequestHeaders.UserAgent.ParseAdd($"agentum-dotnet-sdk/{SdkVersion}");
    }

    // ── Auth ──────────────────────────────────────────────────────────────────

    /// <summary>Set the Bearer JWT for authenticated requests.</summary>
    public AgentumClient SetToken(string token)
    {
        _token = token;
        return this;
    }

    /// <summary>Remove the Bearer JWT.</summary>
    public AgentumClient ClearToken() { _token = null; return this; }

    /// <summary>Current Bearer token, or null if not set.</summary>
    public string? Token => _token;

    /// <summary>Set the API key for management API auth (X-API-Key header).</summary>
    public AgentumClient SetApiKey(string apiKey) { _apiKey = apiKey; return this; }

    /// <summary>Remove the API key.</summary>
    public AgentumClient ClearApiKey() { _apiKey = null; return this; }

    /// <summary>Current API key, or null if not set.</summary>
    public string? ApiKey => _apiKey;

    // ── Internal HTTP helpers ─────────────────────────────────────────────────

    private string ApiUrl(string path) =>
        $"{_baseUrl}/api/v1/{path.TrimStart('/')}";

    private HttpRequestMessage BuildRequest(HttpMethod method, string url, object? body = null)
    {
        var req = new HttpRequestMessage(method, url);
        if (_apiKey is not null)
            req.Headers.Add("X-API-Key", _apiKey);
        if (_token is not null)
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        if (body is not null)
            req.Content = JsonContent.Create(body, options: JsonOpts);
        return req;
    }

    private async Task<T?> SendAsync<T>(HttpRequestMessage req, CancellationToken ct = default)
    {
        using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

        if (!resp.IsSuccessStatusCode)
        {
            string msg = body;
            try
            {
                var err = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(body, JsonOpts);
                if (err?.TryGetValue("error", out var e) == true)
                    msg = e.GetString() ?? body;
            }
            catch { /* use raw body */ }

            throw (int)resp.StatusCode switch
            {
                401 => new AgentumUnauthorizedException(msg, body),
                403 => new AgentumForbiddenException(msg, body),
                404 => new AgentumNotFoundException(msg, body),
                409 => new AgentumConflictException(msg, body),
                _   => new AgentumException(msg, (int)resp.StatusCode, body),
            };
        }

        if (typeof(T) == typeof(bool))
        {
            return (T)(object)(resp.IsSuccessStatusCode);
        }

        if (resp.StatusCode == System.Net.HttpStatusCode.NoContent || string.IsNullOrWhiteSpace(body))
            return default;

        return JsonSerializer.Deserialize<T>(body, JsonOpts);
    }

    private Task<T?> GetAsync<T>(string path, Dictionary<string, string?>? query = null, CancellationToken ct = default)
    {
        var url = ApiUrl(path);
        if (query is { Count: > 0 })
        {
            var qs = HttpUtility.ParseQueryString(string.Empty);
            foreach (var (k, v) in query)
                if (v is not null) qs[k] = v;
            url += "?" + qs;
        }
        return SendAsync<T>(BuildRequest(HttpMethod.Get, url), ct);
    }

    private Task<T?> PostAsync<T>(string path, object? body = null, CancellationToken ct = default) =>
        SendAsync<T>(BuildRequest(HttpMethod.Post, ApiUrl(path), body), ct);

    private Task<T?> PatchAsync<T>(string path, object body, CancellationToken ct = default) =>
        SendAsync<T>(BuildRequest(HttpMethod.Patch, ApiUrl(path), body), ct);

    private Task<T?> PutAsync<T>(string path, object body, CancellationToken ct = default) =>
        SendAsync<T>(BuildRequest(HttpMethod.Put, ApiUrl(path), body), ct);

    private Task DeleteAsync(string path, CancellationToken ct = default) =>
        SendAsync<object>(BuildRequest(HttpMethod.Delete, ApiUrl(path)), ct);

    private static IReadOnlyList<T> UnwrapListResponse<T>(JsonElement raw, string propertyName)
    {
        if (raw.ValueKind == JsonValueKind.Array)
            return JsonSerializer.Deserialize<List<T>>(raw.GetRawText(), JsonOpts) ?? [];
        if (raw.ValueKind == JsonValueKind.Object && raw.TryGetProperty(propertyName, out var arr))
            return JsonSerializer.Deserialize<List<T>>(arr.GetRawText(), JsonOpts) ?? [];
        return [];
    }

    // ── Health ────────────────────────────────────────────────────────────────

    /// <summary>Check that the Agentum API is reachable and healthy.</summary>
    public async Task<HealthResponse> HealthAsync(CancellationToken ct = default)
    {
        using var req = BuildRequest(HttpMethod.Get, $"{_baseUrl}/health");
        return (await SendAsync<HealthResponse>(req, ct).ConfigureAwait(false))!;
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    /// <summary>Register a new agent. Returns agent details + initial session JWT.</summary>
    public async Task<RegisterAgentResponse> RegisterAgentAsync(
        RegisterAgentRequest request, CancellationToken ct = default)
    {
        return (await PostAsync<RegisterAgentResponse>("agents", request, ct).ConfigureAwait(false))!;
    }

    /// <summary>Fetch a single agent by ID.</summary>
    public async Task<Agent> GetAgentAsync(string agentId, CancellationToken ct = default)
    {
        return (await GetAsync<Agent>($"agents/{agentId}", ct: ct).ConfigureAwait(false))!;
    }

    /// <summary>List agents, optionally filtered.</summary>
    public async Task<IReadOnlyList<Agent>> ListAgentsAsync(
        string? status = null, string? team = null, string? search = null,
        int? limit = null, int? offset = null, CancellationToken ct = default)
    {
        var q = new Dictionary<string, string?>
        {
            ["status"] = status, ["team"] = team, ["search"] = search,
            ["limit"]  = limit?.ToString(), ["offset"] = offset?.ToString(),
        };
        // Handle both [] and {"agents":[...]} shapes
        var raw = await GetAsync<JsonElement>("agents", q, ct).ConfigureAwait(false);
        if (raw.ValueKind == JsonValueKind.Array)
            return JsonSerializer.Deserialize<List<Agent>>(raw.GetRawText(), JsonOpts) ?? [];
        if (raw.ValueKind == JsonValueKind.Object && raw.TryGetProperty("agents", out var arr))
            return JsonSerializer.Deserialize<List<Agent>>(arr.GetRawText(), JsonOpts) ?? [];
        return [];
    }

    /// <summary>Update mutable agent fields.</summary>
    public async Task<Agent> UpdateAgentAsync(string agentId, object updates, CancellationToken ct = default)
    {
        return (await PutAsync<Agent>($"agents/{agentId}", updates, ct).ConfigureAwait(false))!;
    }

    /// <summary>Trigger the kill-switch for an agent.</summary>
    public async Task<Agent> KillAgentAsync(string agentId, CancellationToken ct = default)
    {
        return (await PostAsync<Agent>($"agents/{agentId}/kill", ct: ct).ConfigureAwait(false))!;
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    /// <summary>List all sessions.</summary>
    public async Task<IReadOnlyList<Session>> ListSessionsAsync(CancellationToken ct = default)
    {
        var raw = await GetAsync<JsonElement>("sessions", ct: ct).ConfigureAwait(false);
        return UnwrapListResponse<Session>(raw, "sessions");
    }

    /// <summary>Start a new session for the given agent.</summary>
    public async Task<Session> StartSessionAsync(string agentId, CancellationToken ct = default)
    {
        return (await PostAsync<Session>("sessions", new { agent_id = agentId }, ct).ConfigureAwait(false))!;
    }

    /// <summary>End an active session.</summary>
    public Task EndSessionAsync(string sessionId, CancellationToken ct = default) =>
        PostAsync<object>($"sessions/{sessionId}/end", ct: ct);

    /// <summary>Fetch session details.</summary>
    public async Task<Session> GetSessionAsync(string sessionId, CancellationToken ct = default)
    {
        return (await GetAsync<Session>($"sessions/{sessionId}", ct: ct).ConfigureAwait(false))!;
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    /// <summary>Simulate a Cedar policy decision.</summary>
    public async Task<PolicySimulateResponse> SimulatePolicyAsync(
        string agentId, string action, string resource, CancellationToken ct = default)
    {
        return (await PostAsync<PolicySimulateResponse>("policies/simulate",
            new { agent_id = agentId, action, resource }, ct).ConfigureAwait(false))!;
    }

    /// <summary>Return <c>true</c> if Cedar policy allows the action on the resource.</summary>
    public async Task<bool> IsAllowedAsync(
        string agentId, string action, string resource, CancellationToken ct = default)
    {
        var r = await SimulatePolicyAsync(agentId, action, resource, ct).ConfigureAwait(false);
        return r.Outcome == "Allow";
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    /// <summary>Fetch recent audit events.</summary>
    public async Task<IReadOnlyList<AuditEvent>> ListAuditAsync(int limit = 100, CancellationToken ct = default)
    {
        var raw = await GetAsync<JsonElement>("audit",
            new() { ["limit"] = limit.ToString() }, ct).ConfigureAwait(false);
        return UnwrapListResponse<AuditEvent>(raw, "events");
    }

    /// <summary>Ingest a custom audit event. Best-effort — never throws.</summary>
    public async Task IngestAuditEventAsync(
        string agentId, string sessionId, string eventType, CancellationToken ct = default)
    {
        try
        {
            await PostAsync<object>("audit/ingest",
                new { agent_id = agentId, session_id = sessionId, event_type = eventType, outcome = "ok" },
                ct).ConfigureAwait(false);
        }
        catch { /* audit must never block the agent */ }
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    /// <summary>Fetch security alerts.</summary>
    public async Task<IReadOnlyList<Alert>> ListAlertsAsync(CancellationToken ct = default)
    {
        var raw = await GetAsync<JsonElement>("alerts", ct: ct).ConfigureAwait(false);
        return UnwrapListResponse<Alert>(raw, "alerts");
    }

    /// <summary>Acknowledge an alert.</summary>
    public async Task<Alert> AckAlertAsync(string alertId, string? ackedBy = null, CancellationToken ct = default)
    {
        return (await PostAsync<Alert>($"alerts/{alertId}/ack",
            new { acked_by = ackedBy }, ct).ConfigureAwait(false))!;
    }

    // ── Vault / Credentials ───────────────────────────────────────────────────

    /// <summary>Issue a short-lived vault credential.</summary>
    public async Task<CredentialLease> IssueCredentialAsync(
        string agentId, string serviceName, CancellationToken ct = default)
    {
        return (await PostAsync<CredentialLease>("vault/issue",
            new { agent_id = agentId, service_name = serviceName }, ct).ConfigureAwait(false))!;
    }

    /// <summary>Revoke a vault credential lease before its TTL expires.</summary>
    public Task RevokeCredentialAsync(string leaseId, CancellationToken ct = default) =>
        DeleteAsync($"vault/leases/{leaseId}", ct);

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    /// <summary>List shadow (unregistered) agents detected by the gateway.</summary>
    public async Task<IReadOnlyList<ShadowAgent>> ListShadowAgentsAsync(CancellationToken ct = default)
    {
        var raw = await GetAsync<JsonElement>("shadow", ct: ct).ConfigureAwait(false);
        return UnwrapListResponse<ShadowAgent>(raw, "shadow_agents");
    }

    /// <summary>Promote a shadow agent to a registered agent.</summary>
    public async Task<Agent> PromoteShadowAgentAsync(string shadowId, RegisterAgentRequest? body = null, CancellationToken ct = default)
    {
        return (await PostAsync<Agent>($"shadow/{shadowId}/promote", body, ct).ConfigureAwait(false))!;
    }

    // ── HITL ──────────────────────────────────────────────────────────────────

    /// <summary>List pending HITL requests.</summary>
    public async Task<IReadOnlyList<HitlRequest>> ListHitlRequestsAsync(CancellationToken ct = default)
    {
        var raw = await GetAsync<JsonElement>("hitl/requests", ct: ct).ConfigureAwait(false);
        return UnwrapListResponse<HitlRequest>(raw, "requests");
    }

    /// <summary>Fetch a single HITL request by ID.</summary>
    public async Task<HitlRequest> GetHitlRequestAsync(string requestId, CancellationToken ct = default)
    {
        return (await GetAsync<HitlRequest>($"hitl/requests/{requestId}", ct: ct).ConfigureAwait(false))!;
    }

    /// <summary>Approve or deny a HITL request. <paramref name="decision"/> must be "approve" or "deny".</summary>
    public async Task<HitlRequest> DecideHitlRequestAsync(
        string requestId, string decision, string? reason = null, CancellationToken ct = default)
    {
        return (await PostAsync<HitlRequest>($"hitl/requests/{requestId}/decide",
            new { decision, reason }, ct).ConfigureAwait(false))!;
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    /// <summary>Issue a delegation token allowing <paramref name="delegateId"/> to act on behalf of <paramref name="agentId"/>.</summary>
    public async Task<DelegationToken> IssueDelegationAsync(
        string agentId, string delegateId, string scope, CancellationToken ct = default)
    {
        return (await PostAsync<DelegationToken>($"agents/{agentId}/delegate",
            new { delegate_id = delegateId, scope }, ct).ConfigureAwait(false))!;
    }

    /// <summary>Verify a delegation JWT for the given agent.</summary>
    public async Task<DelegationToken> VerifyDelegationAsync(
        string agentId, string token, CancellationToken ct = default)
    {
        return (await GetAsync<DelegationToken>($"agents/{agentId}/delegate/verify",
            new Dictionary<string, string?> { ["token"] = token }, ct).ConfigureAwait(false))!;
    }

    // ── MCP Servers ───────────────────────────────────────────────────────────

    /// <summary>List registered MCP servers.</summary>
    public async Task<IReadOnlyList<McpServer>> ListMcpServersAsync(CancellationToken ct = default)
    {
        var raw = await GetAsync<JsonElement>("mcp/servers", ct: ct).ConfigureAwait(false);
        return UnwrapListResponse<McpServer>(raw, "servers");
    }

    // ── IDisposable ───────────────────────────────────────────────────────────

    public void Dispose()
    {
        if (_ownsHttpClient)
            _http.Dispose();
    }
}
