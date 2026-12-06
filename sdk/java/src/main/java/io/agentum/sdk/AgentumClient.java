package io.agentum.sdk;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jdk8.Jdk8Module;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Agentum Java SDK client.
 *
 * <p>Uses Java 11+ {@code java.net.http.HttpClient} — no external HTTP
 * dependency. All API methods return {@code CompletableFuture} for
 * non-blocking use in reactive and virtual-thread applications.
 *
 * <p>Quick start:
 * <pre>{@code
 * AgentumClient client = AgentumClient.builder("http://localhost:7071").build();
 *
 * RegisterAgentResponse reg = client.registerAgent(RegisterAgentRequest.builder()
 *         .name("my-bot")
 *         .ownerEmail("owner@example.com")
 *         .purpose("data processing")
 *         .build()).join();
 *
 * client.setToken(reg.getSessionJwt());
 * boolean allowed = client.isAllowed(reg.getAgentId(), "http.get", "https://api.example.com").join();
 * }</pre>
 */
public class AgentumClient implements AutoCloseable {

    private static final String SDK_VERSION = "0.1.0";
    private static final ObjectMapper MAPPER = buildMapper();

    private final String baseUrl;
    private final HttpClient http;
    private volatile String token;
    private volatile String apiKey;

    // ── Builder ───────────────────────────────────────────────────────────────

    private AgentumClient(Builder builder) {
        this.baseUrl = builder.baseUrl.replaceAll("/+$", "");
        this.token   = builder.token;
        this.apiKey  = builder.apiKey;
        this.http    = (builder.httpClient != null) ? builder.httpClient :
                HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(10))
                        .build();
    }

    public static Builder builder(String baseUrl) {
        return new Builder(baseUrl);
    }

    public static final class Builder {
        private final String baseUrl;
        private String token;
        private String apiKey;
        private HttpClient httpClient;

        private Builder(String baseUrl) { this.baseUrl = baseUrl; }

        public Builder token(String token) { this.token = token; return this; }
        public Builder apiKey(String apiKey) { this.apiKey = apiKey; return this; }
        public Builder httpClient(HttpClient hc) { this.httpClient = hc; return this; }
        public AgentumClient build() { return new AgentumClient(this); }
    }

    // ── Auth ──────────────────────────────────────────────────────────────────

    /** Set the Bearer JWT for authenticated requests. Returns {@code this} for chaining. */
    public AgentumClient setToken(String token) {
        this.token = token;
        return this;
    }

    /** Return the current Bearer token, or {@code null} if not set. */
    public String getToken() { return token; }

    /** Set the API key for management API auth (X-API-Key header). Returns {@code this}. */
    public AgentumClient setApiKey(String apiKey) { this.apiKey = apiKey; return this; }
    /** Return the current API key, or {@code null} if not set. */
    public String getApiKey() { return apiKey; }

    // ── Internal HTTP helpers ─────────────────────────────────────────────────

    private static ObjectMapper buildMapper() {
        return new ObjectMapper()
                .registerModule(new Jdk8Module())
                .registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
                .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }

    private String apiUrl(String path) {
        return baseUrl + "/api/v1/" + path.replaceAll("^/+", "");
    }

    private HttpRequest.Builder baseRequest(String url) {
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Accept", "application/json")
                .header("User-Agent", "agentum-java-sdk/" + SDK_VERSION)
                .timeout(Duration.ofSeconds(15));
        if (token != null && !token.isEmpty()) {
            b.header("Authorization", "Bearer " + token);
        }
        if (apiKey != null && !apiKey.isEmpty()) {
            b.header("X-API-Key", apiKey);
        }
        return b;
    }

    private <T> CompletableFuture<T> get(String path, Map<String, String> query, TypeReference<T> type) {
        String url = apiUrl(path);
        if (query != null && !query.isEmpty()) {
            url += "?" + encodeQuery(query);
        }
        HttpRequest req = baseRequest(url).GET().build();
        return sendAndDecode(req, type);
    }

    private <T> CompletableFuture<T> post(String path, Object body, TypeReference<T> type) {
        String url = apiUrl(path);
        try {
            String json = (body != null) ? MAPPER.writeValueAsString(body) : "{}";
            HttpRequest req = baseRequest(url)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .build();
            return sendAndDecode(req, type);
        } catch (Exception e) {
            return CompletableFuture.failedFuture(new AgentumException("serialise request", e));
        }
    }

    private <T> CompletableFuture<T> put(String path, Object body, TypeReference<T> type) {
        String url = apiUrl(path);
        try {
            String json = MAPPER.writeValueAsString(body);
            HttpRequest req = baseRequest(url)
                    .header("Content-Type", "application/json")
                    .PUT(HttpRequest.BodyPublishers.ofString(json))
                    .build();
            return sendAndDecode(req, type);
        } catch (Exception e) {
            return CompletableFuture.failedFuture(new AgentumException("serialise request", e));
        }
    }

    private <T> CompletableFuture<T> patch(String path, Object body, TypeReference<T> type) {
        String url = apiUrl(path);
        try {
            String json = MAPPER.writeValueAsString(body);
            HttpRequest req = baseRequest(url)
                    .header("Content-Type", "application/json")
                    .method("PATCH", HttpRequest.BodyPublishers.ofString(json))
                    .build();
            return sendAndDecode(req, type);
        } catch (Exception e) {
            return CompletableFuture.failedFuture(new AgentumException("serialise request", e));
        }
    }

    private CompletableFuture<Void> delete(String path) {
        String url = apiUrl(path);
        HttpRequest req = baseRequest(url)
                .DELETE()
                .build();
        return sendAndDecode(req, null);
    }

    private <T> CompletableFuture<T> sendAndDecode(HttpRequest req, TypeReference<T> type) {
        return http.sendAsync(req, HttpResponse.BodyHandlers.ofString())
                .thenApply(resp -> {
                    if (resp.statusCode() >= 300) {
                        String msg = extractErrorMessage(resp.body());
                        throw new CompletionException(
                                new AgentumException(msg, resp.statusCode(), resp.body()));
                    }
                    if (type == null || resp.statusCode() == 204) {
                        return null;
                    }
                    try {
                        return MAPPER.<T>readValue(resp.body(), type);
                    } catch (Exception e) {
                        throw new CompletionException(
                                new AgentumException("deserialise response: " + e.getMessage(), e));
                    }
                });
    }

    @SuppressWarnings("unchecked")
    private <T> List<T> unwrapList(Object raw, String key, Class<T> itemType) {
        try {
            if (raw instanceof List) {
                String json = MAPPER.writeValueAsString(raw);
                return MAPPER.readValue(json,
                        MAPPER.getTypeFactory().constructCollectionType(List.class, itemType));
            }
            if (raw instanceof Map) {
                Object items = ((Map<?, ?>) raw).get(key);
                String json = MAPPER.writeValueAsString(items);
                return MAPPER.readValue(json,
                        MAPPER.getTypeFactory().constructCollectionType(List.class, itemType));
            }
            return Collections.emptyList();
        } catch (Exception e) {
            throw new CompletionException(new AgentumException("parse list: " + key, e));
        }
    }

    private static String extractErrorMessage(String body) {
        try {
            Map<?, ?> m = MAPPER.readValue(body, Map.class);
            Object err = m.get("error");
            return (err != null) ? err.toString() : body;
        } catch (Exception e) {
            return body;
        }
    }

    private static String encodeQuery(Map<String, String> params) {
        StringJoiner sj = new StringJoiner("&");
        params.forEach((k, v) -> {
            if (v != null && !v.isEmpty()) {
                sj.add(URLEncoder.encode(k, StandardCharsets.UTF_8) + "=" +
                        URLEncoder.encode(v, StandardCharsets.UTF_8));
            }
        });
        return sj.toString();
    }

    // ── Health ────────────────────────────────────────────────────────────────

    /** Check that the Agentum API is healthy. */
    public CompletableFuture<HealthResponse> health() {
        HttpRequest req = baseRequest(baseUrl + "/health").GET().build();
        return sendAndDecode(req, new TypeReference<HealthResponse>() {});
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    /** Register a new agent. Returns agent details + initial session JWT. */
    public CompletableFuture<RegisterAgentResponse> registerAgent(RegisterAgentRequest req) {
        if (req.getFramework() == null) req.setFramework("agentum-java-sdk");
        if (req.getDeclaredTools() == null) req.setDeclaredTools(Collections.emptyList());
        if (req.getDataClasses() == null) req.setDataClasses(Collections.emptyList());
        return post("agents", req, new TypeReference<RegisterAgentResponse>() {});
    }

    /** Fetch a single agent by ID. */
    public CompletableFuture<Agent> getAgent(String agentId) {
        return get("agents/" + agentId, null, new TypeReference<Agent>() {});
    }

    /** List agents. Pass {@code null} for no filters. */
    public CompletableFuture<List<Agent>> listAgents(ListAgentsOptions opts) {
        Map<String, String> q = new LinkedHashMap<>();
        if (opts != null) {
            if (opts.getStatus() != null) q.put("status", opts.getStatus());
            if (opts.getTeam() != null) q.put("team", opts.getTeam());
            if (opts.getSearch() != null) q.put("search", opts.getSearch());
            if (opts.getLimit() > 0) q.put("limit", String.valueOf(opts.getLimit()));
            if (opts.getOffset() > 0) q.put("offset", String.valueOf(opts.getOffset()));
        }
        // Handle both [] and {"agents":[...]} response shapes
        return get("agents", q, new TypeReference<Object>() {})
                .thenApply(raw -> {
                    try {
                        if (raw instanceof List) {
                            String json = MAPPER.writeValueAsString(raw);
                            return MAPPER.readValue(json, new TypeReference<List<Agent>>() {});
                        }
                        if (raw instanceof Map) {
                            Object agents = ((Map<?, ?>) raw).get("agents");
                            String json = MAPPER.writeValueAsString(agents);
                            return MAPPER.<List<Agent>>readValue(json, new TypeReference<List<Agent>>() {});
                        }
                        return Collections.<Agent>emptyList();
                    } catch (Exception e) {
                        throw new CompletionException(new AgentumException("parse agents list", e));
                    }
                });
    }

    /** Update mutable agent fields. */
    public CompletableFuture<Agent> updateAgent(String agentId, Map<String, Object> req) {
        return put("agents/" + agentId, req, new TypeReference<Agent>() {});
    }

    /** Trigger the agent kill-switch. */
    public CompletableFuture<Agent> killAgent(String agentId) {
        return post("agents/" + agentId + "/kill", null, new TypeReference<Agent>() {});
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    /** List all sessions. */
    public CompletableFuture<List<Session>> listSessions() {
        return get("sessions", null, new TypeReference<Object>() {})
                .thenApply(raw -> unwrapList(raw, "sessions", Session.class));
    }

    /** Start a new session for the agent. */
    public CompletableFuture<Session> startSession(String agentId) {
        return post("sessions", Map.of("agent_id", agentId), new TypeReference<Session>() {});
    }

    /** End an active session. */
    public CompletableFuture<Void> endSession(String sessionId) {
        return post("sessions/" + sessionId + "/end", null, null);
    }

    /** Fetch session details. */
    public CompletableFuture<Session> getSession(String sessionId) {
        return get("sessions/" + sessionId, null, new TypeReference<Session>() {});
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    /** Simulate a Cedar policy decision without performing the action. */
    public CompletableFuture<PolicySimulateResponse> simulatePolicy(
            String agentId, String action, String resource) {
        Map<String, String> body = Map.of(
                "agent_id", agentId, "action", action, "resource", resource);
        return post("policies/simulate", body, new TypeReference<PolicySimulateResponse>() {});
    }

    /** Return {@code true} if Cedar policy allows {@code action} on {@code resource}. */
    public CompletableFuture<Boolean> isAllowed(String agentId, String action, String resource) {
        return simulatePolicy(agentId, action, resource)
                .thenApply(r -> "Allow".equals(r.getOutcome()));
    }

    // ── Audit ─────────────────────────────────────────────────────────────────

    /** Fetch recent audit events (up to {@code limit}). */
    public CompletableFuture<List<AuditEvent>> listAudit(int limit) {
        Map<String, String> q = limit > 0
                ? Map.of("limit", String.valueOf(limit))
                : Collections.emptyMap();
        return get("audit", q, new TypeReference<Object>() {})
                .thenApply(raw -> unwrapList(raw, "events", AuditEvent.class));
    }

    /** Ingest a custom audit event. Best-effort — never throws. */
    public void ingestAuditEvent(String agentId, String sessionId, String eventType) {
        Map<String, String> body = Map.of(
                "agent_id", agentId, "session_id", sessionId,
                "event_type", eventType, "outcome", "ok");
        post("audit/ingest", body, null).exceptionally(e -> null); // fire-and-forget
    }

    // ── Vault / Credentials ───────────────────────────────────────────────────

    /** Issue a short-lived vault credential. */
    public CompletableFuture<CredentialLease> issueCredential(String agentId, String serviceName) {
        Map<String, String> body = Map.of("agent_id", agentId, "service_name", serviceName);
        return post("vault/issue", body, new TypeReference<CredentialLease>() {});
    }

    /** Revoke a vault credential lease. */
    public CompletableFuture<Void> revokeCredential(String leaseId) {
        return delete("vault/leases/" + leaseId);
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    /** Fetch security alerts. */
    public CompletableFuture<List<Alert>> listAlerts() {
        return get("alerts", null, new TypeReference<Object>() {})
                .thenApply(raw -> unwrapList(raw, "alerts", Alert.class));
    }

    /** Acknowledge a security alert. */
    public CompletableFuture<Alert> ackAlert(String alertId, String ackedBy) {
        Map<String, String> body = Map.of("acked_by", ackedBy);
        return post("alerts/" + alertId + "/ack", body, new TypeReference<Alert>() {});
    }

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    /** List unregistered agents detected by the gateway. */
    public CompletableFuture<List<ShadowAgent>> listShadowAgents() {
        return get("shadow", null, new TypeReference<Object>() {})
                .thenApply(raw -> unwrapList(raw, "shadow_agents", ShadowAgent.class));
    }

    /** Promote a shadow agent to a registered agent. */
    public CompletableFuture<Agent> promoteShadowAgent(String shadowId) {
        return post("shadow/" + shadowId + "/promote", null, new TypeReference<Agent>() {});
    }

    // ── HITL ──────────────────────────────────────────────────────────────────

    /** List pending HITL requests. */
    public CompletableFuture<List<HitlRequest>> listHitlRequests() {
        return get("hitl/requests", null, new TypeReference<Object>() {})
                .thenApply(raw -> unwrapList(raw, "requests", HitlRequest.class));
    }

    /** Fetch a single HITL request by ID. */
    public CompletableFuture<HitlRequest> getHitlRequest(String requestId) {
        return get("hitl/requests/" + requestId, null, new TypeReference<HitlRequest>() {});
    }

    /** Approve or deny a HITL request. {@code decision} must be {@code "approve"} or {@code "deny"}. */
    public CompletableFuture<HitlRequest> decideHitlRequest(String requestId, String decision, String reason) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("decision", decision);
        if (reason != null && !reason.isEmpty()) body.put("reason", reason);
        return post("hitl/requests/" + requestId + "/decide", body, new TypeReference<HitlRequest>() {});
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    /** Issue a delegation token allowing {@code delegateId} to act on behalf of {@code agentId}. */
    public CompletableFuture<DelegationToken> issueDelegation(
            String agentId, String delegateId, String scope) {
        Map<String, String> body = Map.of("delegate_id", delegateId, "scope", scope);
        return post("agents/" + agentId + "/delegate", body, new TypeReference<DelegationToken>() {});
    }

    /** Verify a delegation JWT for the given agent. */
    public CompletableFuture<DelegationToken> verifyDelegation(String agentId, String token) {
        return get("agents/" + agentId + "/delegate/verify",
                Map.of("token", token), new TypeReference<DelegationToken>() {});
    }

    // ── MCP Servers ───────────────────────────────────────────────────────────

    /** List registered MCP servers. */
    public CompletableFuture<List<McpServer>> listMcpServers() {
        return get("mcp/servers", null, new TypeReference<Object>() {})
                .thenApply(raw -> unwrapList(raw, "servers", McpServer.class));
    }

    @Override
    public void close() {
        // HttpClient in Java 11 has no explicit close; resources are GC'd.
        // Override for try-with-resources compatibility.
    }

    // ── Model classes ─────────────────────────────────────────────────────────

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class RegisterAgentRequest {
        private String name;
        @JsonProperty("owner_email") private String ownerEmail;
        private String purpose;
        @JsonProperty("owner_team") private String ownerTeam;
        private String framework;
        @JsonProperty("declared_tools") private List<String> declaredTools;
        @JsonProperty("data_classes") private List<String> dataClasses;
        @JsonProperty("trust_level") private String trustLevel;

        public static Builder builder() { return new Builder(); }
        public static final class Builder {
            private final RegisterAgentRequest r = new RegisterAgentRequest();
            public Builder name(String v) { r.name = v; return this; }
            public Builder ownerEmail(String v) { r.ownerEmail = v; return this; }
            public Builder purpose(String v) { r.purpose = v; return this; }
            public Builder ownerTeam(String v) { r.ownerTeam = v; return this; }
            public Builder framework(String v) { r.framework = v; return this; }
            public Builder declaredTools(List<String> v) { r.declaredTools = v; return this; }
            public Builder dataClasses(List<String> v) { r.dataClasses = v; return this; }
            public Builder trustLevel(String v) { r.trustLevel = v; return this; }
            public RegisterAgentRequest build() { return r; }
        }

        // Getters + setters (minimal, for internal SDK use)
        public String getName() { return name; }
        public String getOwnerEmail() { return ownerEmail; }
        public String getPurpose() { return purpose; }
        public String getFramework() { return framework; }
        public void setFramework(String v) { this.framework = v; }
        public List<String> getDeclaredTools() { return declaredTools; }
        public void setDeclaredTools(List<String> v) { this.declaredTools = v; }
        public List<String> getDataClasses() { return dataClasses; }
        public void setDataClasses(List<String> v) { this.dataClasses = v; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class RegisterAgentResponse {
        @JsonProperty("agent_id") private String agentId;
        private String name;
        private String status;
        @JsonProperty("public_key_pem") private String publicKeyPem;
        @JsonProperty("session_jwt") private String sessionJwt;

        public String getAgentId() { return agentId; }
        public String getName() { return name; }
        public String getStatus() { return status; }
        public String getPublicKeyPem() { return publicKeyPem; }
        public String getSessionJwt() { return sessionJwt; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Agent {
        @JsonProperty("agent_id") private String agentId;
        private String name;
        @JsonProperty("owner_email") private String ownerEmail;
        @JsonProperty("owner_team") private String ownerTeam;
        private String purpose;
        private String framework;
        @JsonProperty("declared_tools") private List<String> declaredTools;
        @JsonProperty("data_classes") private List<String> dataClasses;
        @JsonProperty("trust_level") private String trustLevel;
        private String status;
        private int version;
        @JsonProperty("created_at") private Instant createdAt;
        @JsonProperty("updated_at") private Instant updatedAt;
        @JsonProperty("last_active") private Instant lastActive;

        public String getAgentId() { return agentId; }
        public String getName() { return name; }
        public String getOwnerEmail() { return ownerEmail; }
        public String getStatus() { return status; }
        public String getTrustLevel() { return trustLevel; }
        public List<String> getDeclaredTools() { return declaredTools; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ListAgentsOptions {
        private String status, team, search;
        private int limit, offset;

        public static Builder builder() { return new Builder(); }
        public static final class Builder {
            private final ListAgentsOptions o = new ListAgentsOptions();
            public Builder status(String v) { o.status = v; return this; }
            public Builder team(String v) { o.team = v; return this; }
            public Builder search(String v) { o.search = v; return this; }
            public Builder limit(int v) { o.limit = v; return this; }
            public Builder offset(int v) { o.offset = v; return this; }
            public ListAgentsOptions build() { return o; }
        }

        public String getStatus() { return status; }
        public String getTeam() { return team; }
        public String getSearch() { return search; }
        public int getLimit() { return limit; }
        public int getOffset() { return offset; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Session {
        @JsonProperty("session_id") private String sessionId;
        @JsonProperty("agent_id") private String agentId;
        private String jwt;
        @JsonProperty("started_at") private Instant startedAt;
        @JsonProperty("ended_at") private Instant endedAt;

        public String getSessionId() { return sessionId; }
        public String getAgentId() { return agentId; }
        public String getJwt() { return jwt; }
        public Instant getStartedAt() { return startedAt; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class PolicySimulateResponse {
        private String outcome;
        @JsonProperty("rule_id") private String ruleId;
        private String reason;

        public String getOutcome() { return outcome; }
        public String getRuleId() { return ruleId; }
        public String getReason() { return reason; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class AuditEvent {
        @JsonProperty("event_id") private String eventId;
        @JsonProperty("event_type") private String eventType;
        private Instant ts;
        @JsonProperty("agent_id") private String agentId;
        private String outcome;
        @JsonProperty("risk_score") private double riskScore;

        public String getEventId() { return eventId; }
        public String getEventType() { return eventType; }
        public String getAgentId() { return agentId; }
        public String getOutcome() { return outcome; }
        public double getRiskScore() { return riskScore; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Alert {
        @JsonProperty("alert_id") private String alertId;
        private Instant ts;
        @JsonProperty("agent_id") private String agentId;
        @JsonProperty("alert_type") private String alertType;
        private String severity;
        private String title;
        private boolean acked;

        public String getAlertId() { return alertId; }
        public String getAlertType() { return alertType; }
        public String getSeverity() { return severity; }
        public String getTitle() { return title; }
        public boolean isAcked() { return acked; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class CredentialLease {
        @JsonProperty("lease_id") private String leaseId;
        @JsonProperty("agent_id") private String agentId;
        @JsonProperty("service_name") private String serviceName;
        private String value;
        @JsonProperty("expires_at") private Instant expiresAt;

        public String getLeaseId() { return leaseId; }
        public String getValue() { return value; }
        public Instant getExpiresAt() { return expiresAt; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ShadowAgent {
        @JsonProperty("shadow_id") private String shadowId;
        @JsonProperty("source_ip") private String sourceIp;
        @JsonProperty("detected_framework") private String detectedFramework;
        private String endpoint;
        @JsonProperty("request_count") private int requestCount;

        public String getShadowId() { return shadowId; }
        public String getSourceIp() { return sourceIp; }
        public String getDetectedFramework() { return detectedFramework; }
        public int getRequestCount() { return requestCount; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class McpServer {
        @JsonProperty("server_id") private String serverId;
        private String name;
        private String url;
        private String status;

        public String getServerId() { return serverId; }
        public String getName() { return name; }
        public String getUrl() { return url; }
        public String getStatus() { return status; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class HitlRequest {
        @JsonProperty("request_id") private String requestId;
        @JsonProperty("agent_id") private String agentId;
        @JsonProperty("session_id") private String sessionId;
        private String action;
        private String resource;
        private String reason;
        private String status;
        private String decision;
        @JsonProperty("decided_by") private String decidedBy;
        @JsonProperty("created_at") private Instant createdAt;
        @JsonProperty("decided_at") private Instant decidedAt;

        public String getRequestId() { return requestId; }
        public String getAgentId() { return agentId; }
        public String getSessionId() { return sessionId; }
        public String getAction() { return action; }
        public String getResource() { return resource; }
        public String getReason() { return reason; }
        public String getStatus() { return status; }
        public String getDecision() { return decision; }
        public String getDecidedBy() { return decidedBy; }
        public Instant getCreatedAt() { return createdAt; }
        public Instant getDecidedAt() { return decidedAt; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class DelegationToken {
        private String token;
        @JsonProperty("agent_id") private String agentId;
        @JsonProperty("delegate_id") private String delegateId;
        private String scope;
        @JsonProperty("expires_at") private Instant expiresAt;

        public String getToken() { return token; }
        public String getAgentId() { return agentId; }
        public String getDelegateId() { return delegateId; }
        public String getScope() { return scope; }
        public Instant getExpiresAt() { return expiresAt; }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class HealthResponse {
        private String status;
        private String version;

        public String getStatus() { return status; }
        public String getVersion() { return version; }
    }
}
