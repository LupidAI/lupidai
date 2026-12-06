package io.agentum.sdk;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.*;

import java.net.http.HttpClient;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link AgentumClient} using OkHttp MockWebServer.
 */
class AgentumClientTest {

    private MockWebServer server;
    private AgentumClient client;

    @BeforeEach
    void setUp() throws Exception {
        server = new MockWebServer();
        server.start();
        client = AgentumClient.builder(server.url("/").toString().replaceAll("/$", ""))
                .httpClient(HttpClient.newHttpClient())
                .build();
    }

    @AfterEach
    void tearDown() throws Exception {
        server.shutdown();
    }

    private void enqueue(int status, String body) {
        server.enqueue(new MockResponse()
                .setResponseCode(status)
                .setHeader("Content-Type", "application/json")
                .setBody(body));
    }

    // ── Health ────────────────────────────────────────────────────────────────

    @Test
    void health_returnsOk() {
        enqueue(200, """
                {"status":"ok","version":"0.1.0"}
                """);
        AgentumClient.HealthResponse h = client.health().join();
        assertEquals("ok", h.getStatus());
        assertEquals("0.1.0", h.getVersion());
    }

    // ── Register agent ────────────────────────────────────────────────────────

    @Test
    void registerAgent_returnsDetails() {
        enqueue(201, """
                {"agent_id":"a-uuid","name":"test-bot","status":"active",
                 "public_key_pem":"---PEM---","session_jwt":"jwt.tok.en"}
                """);
        AgentumClient.RegisterAgentResponse r = client.registerAgent(
                AgentumClient.RegisterAgentRequest.builder()
                        .name("test-bot")
                        .ownerEmail("owner@example.com")
                        .purpose("testing")
                        .build()
        ).join();

        assertEquals("a-uuid", r.getAgentId());
        assertEquals("jwt.tok.en", r.getSessionJwt());
        assertEquals("active", r.getStatus());
    }

    @Test
    void registerAgent_defaultsFramework() throws Exception {
        enqueue(201, """
                {"agent_id":"a1","name":"bot","status":"active",
                 "public_key_pem":"","session_jwt":"tok"}
                """);
        client.registerAgent(
                AgentumClient.RegisterAgentRequest.builder()
                        .name("bot").ownerEmail("o@test.com").purpose("test").build()
        ).join();

        String requestBody = server.takeRequest().getBody().readUtf8();
        assertTrue(requestBody.contains("agentum-java-sdk"),
                "Expected default framework in body, got: " + requestBody);
    }

    // ── List agents ───────────────────────────────────────────────────────────

    @Test
    void listAgents_arrayResponse() {
        enqueue(200, """
                [{"agent_id":"a1","name":"bot1","declared_tools":[],"data_classes":[]},
                 {"agent_id":"a2","name":"bot2","declared_tools":[],"data_classes":[]}]
                """);
        List<AgentumClient.Agent> agents = client.listAgents(null).join();
        assertEquals(2, agents.size());
        assertEquals("a1", agents.get(0).getAgentId());
    }

    @Test
    void listAgents_wrappedResponse() {
        enqueue(200, """
                {"agents":[{"agent_id":"a1","name":"bot1","declared_tools":[],"data_classes":[]}]}
                """);
        List<AgentumClient.Agent> agents = client.listAgents(null).join();
        assertEquals(1, agents.size());
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    @Test
    void simulatePolicy_allow() {
        enqueue(200, """
                {"outcome":"Allow","rule_id":null,"reason":null}
                """);
        AgentumClient.PolicySimulateResponse r =
                client.simulatePolicy("a1", "http.get", "https://api.example.com").join();
        assertEquals("Allow", r.getOutcome());
    }

    @Test
    void isAllowed_trueWhenAllow() {
        enqueue(200, """
                {"outcome":"Allow"}
                """);
        assertTrue(client.isAllowed("a1", "http.get", "https://api.example.com").join());
    }

    @Test
    void isAllowed_falseWhenDeny() {
        enqueue(200, """
                {"outcome":"Deny"}
                """);
        assertFalse(client.isAllowed("a1", "http.delete", "https://api.example.com").join());
    }

    // ── Sessions ──────────────────────────────────────────────────────────────

    @Test
    void startSession_returnsSession() {
        enqueue(200, """
                {"session_id":"s-1","agent_id":"a1","jwt":"jwt-tok","started_at":"2024-01-01T00:00:00Z"}
                """);
        AgentumClient.Session s = client.startSession("a1").join();
        assertEquals("s-1", s.getSessionId());
        assertEquals("a1", s.getAgentId());
    }

    @Test
    void endSession_completesNormally() {
        enqueue(200, "{}");
        assertDoesNotThrow(() -> client.endSession("s-1").join());
    }

    // ── Credentials ───────────────────────────────────────────────────────────

    @Test
    void issueCredential_returnsLease() {
        enqueue(200, """
                {"lease_id":"l-1","agent_id":"a1","service_name":"stripe",
                 "value":"sk_test_secret","expires_at":"2024-01-01T01:00:00Z"}
                """);
        AgentumClient.CredentialLease lease = client.issueCredential("a1", "stripe").join();
        assertEquals("l-1", lease.getLeaseId());
        assertEquals("sk_test_secret", lease.getValue());
    }

    @Test
    void revokeCredential_sendsDeleteToVaultLeases() throws Exception {
        enqueue(204, "");
        client.revokeCredential("l-1").join();
        var req = server.takeRequest();
        assertEquals("DELETE", req.getMethod());
        assertTrue(req.getPath().contains("vault/leases/l-1"),
                "Expected DELETE to vault/leases/l-1, got: " + req.getPath());
    }

    // ── Sessions (listSessions) ────────────────────────────────────────────────

    @Test
    void listSessions_returnsList() {
        enqueue(200, """
                [{"session_id":"s-1","agent_id":"a1","jwt":"tok","started_at":"2024-01-01T00:00:00Z"}]
                """);
        List<AgentumClient.Session> sessions = client.listSessions().join();
        assertEquals(1, sessions.size());
        assertEquals("s-1", sessions.get(0).getSessionId());
    }

    // ── HITL ──────────────────────────────────────────────────────────────────

    @Test
    void listHitlRequests_returnsList() {
        enqueue(200, """
                [{"request_id":"hr-1","agent_id":"a1","action":"delete","resource":"db","status":"pending"}]
                """);
        List<AgentumClient.HitlRequest> reqs = client.listHitlRequests().join();
        assertEquals(1, reqs.size());
        assertEquals("hr-1", reqs.get(0).getRequestId());
        assertEquals("pending", reqs.get(0).getStatus());
    }

    @Test
    void getHitlRequest_returnsRequest() {
        enqueue(200, """
                {"request_id":"hr-1","agent_id":"a1","action":"delete","resource":"db","status":"pending"}
                """);
        AgentumClient.HitlRequest req = client.getHitlRequest("hr-1").join();
        assertEquals("hr-1", req.getRequestId());
    }

    @Test
    void decideHitlRequest_sendsApproval() throws Exception {
        enqueue(200, """
                {"request_id":"hr-1","agent_id":"a1","action":"delete","resource":"db",
                 "status":"decided","decision":"approve"}
                """);
        AgentumClient.HitlRequest req = client.decideHitlRequest("hr-1", "approve", "looks good").join();
        assertEquals("approve", req.getDecision());
        var recorded = server.takeRequest();
        assertTrue(recorded.getPath().contains("hitl/requests/hr-1/decide"),
                "Expected path hitl/requests/hr-1/decide, got: " + recorded.getPath());
        assertEquals("POST", recorded.getMethod());
    }

    // ── Delegation ────────────────────────────────────────────────────────────

    @Test
    void issueDelegation_sendsToCorrectPath() throws Exception {
        enqueue(200, """
                {"token":"del.tok.en","agent_id":"a1","delegate_id":"a2","scope":"read","expires_at":"2024-12-31T00:00:00Z"}
                """);
        AgentumClient.DelegationToken tok = client.issueDelegation("a1", "a2", "read").join();
        assertEquals("del.tok.en", tok.getToken());
        var recorded = server.takeRequest();
        assertTrue(recorded.getPath().contains("agents/a1/delegate"),
                "Expected path agents/a1/delegate, got: " + recorded.getPath());
        assertEquals("POST", recorded.getMethod());
    }

    @Test
    void verifyDelegation_sendsGetWithToken() throws Exception {
        enqueue(200, """
                {"token":"del.tok.en","agent_id":"a1","delegate_id":"a2","scope":"read"}
                """);
        client.verifyDelegation("a1", "del.tok.en").join();
        var recorded = server.takeRequest();
        assertTrue(recorded.getPath().contains("agents/a1/delegate/verify"),
                "Expected path agents/a1/delegate/verify, got: " + recorded.getPath());
        assertEquals("GET", recorded.getMethod());
    }

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    @Test
    void listShadowAgents_usesCorrectPath() throws Exception {
        enqueue(200, """
                [{"shadow_id":"sh-1","source_ip":"10.0.0.1","detected_framework":"langchain","request_count":3}]
                """);
        List<AgentumClient.ShadowAgent> agents = client.listShadowAgents().join();
        assertEquals(1, agents.size());
        assertEquals("sh-1", agents.get(0).getShadowId());
        var recorded = server.takeRequest();
        assertTrue(recorded.getPath().contains("/api/v1/shadow"),
                "Expected path /api/v1/shadow (not /agents/shadow), got: " + recorded.getPath());
    }

    @Test
    void promoteShadowAgent_postsToPromotePath() throws Exception {
        enqueue(200, """
                {"agent_id":"a-new","name":"promoted-bot","status":"active"}
                """);
        client.promoteShadowAgent("sh-1").join();
        var recorded = server.takeRequest();
        assertTrue(recorded.getPath().contains("shadow/sh-1/promote"),
                "Expected path shadow/sh-1/promote, got: " + recorded.getPath());
        assertEquals("POST", recorded.getMethod());
    }

    // ── Update Agent (PUT) ─────────────────────────────────────────────────────

    @Test
    void updateAgent_usesPutMethod() throws Exception {
        enqueue(200, """
                {"agent_id":"a1","name":"updated-bot","status":"active","declared_tools":[],"data_classes":[]}
                """);
        client.updateAgent("a1", Map.of("name", "updated-bot")).join();
        var recorded = server.takeRequest();
        assertEquals("PUT", recorded.getMethod(),
                "Expected PUT method for updateAgent, got: " + recorded.getMethod());
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    @Test
    void listAlerts_returnsAlerts() {
        enqueue(200, """
                [{"alert_id":"al-1","alert_type":"policy_violation","severity":"high",
                  "title":"Test alert","acked":false}]
                """);
        List<AgentumClient.Alert> alerts = client.listAlerts().join();
        assertEquals(1, alerts.size());
        assertEquals("al-1", alerts.get(0).getAlertId());
        assertEquals("high", alerts.get(0).getSeverity());
        assertFalse(alerts.get(0).isAcked());
    }

    // ── Error handling ────────────────────────────────────────────────────────

    @Test
    void errorHandling_404_throwsAgentumException() {
        enqueue(404, """
                {"error":"agent not found"}
                """);
        CompletionException ex = assertThrows(CompletionException.class,
                () -> client.getAgent("missing").join());
        assertInstanceOf(AgentumException.class, ex.getCause());
        AgentumException ae = (AgentumException) ex.getCause();
        assertTrue(ae.isNotFound());
        assertEquals(404, ae.getStatusCode());
    }

    @Test
    void errorHandling_401_isUnauthorized() {
        enqueue(401, """
                {"error":"Unauthorized"}
                """);
        CompletionException ex = assertThrows(CompletionException.class,
                () -> client.listAgents(null).join());
        assertTrue(((AgentumException) ex.getCause()).isUnauthorized());
    }

    @Test
    void errorHandling_409_isConflict() {
        enqueue(409, """
                {"error":"an agent with that name already exists"}
                """);
        CompletionException ex = assertThrows(CompletionException.class,
                () -> client.registerAgent(
                        AgentumClient.RegisterAgentRequest.builder()
                                .name("dup").ownerEmail("o@t.com").purpose("t").build()
                ).join());
        assertTrue(((AgentumException) ex.getCause()).isConflict());
    }

    // ── Auth header ───────────────────────────────────────────────────────────

    @Test
    void setToken_attachesAuthorizationHeader() throws Exception {
        enqueue(200, "[]");
        client.setToken("my-jwt");
        client.listAgents(null).join();
        String auth = server.takeRequest().getHeader("Authorization");
        assertEquals("Bearer my-jwt", auth);
    }

    @Test
    void noToken_noAuthorizationHeader() throws Exception {
        enqueue(200, "[]");
        client.listAgents(null).join();
        String auth = server.takeRequest().getHeader("Authorization");
        assertNull(auth);
    }

    // ── AutoCloseable ─────────────────────────────────────────────────────────

    @Test
    void tryWithResources_doesNotThrow() {
        assertDoesNotThrow(() -> {
            try (AgentumClient c = AgentumClient.builder("http://localhost:7071").build()) {
                assertNotNull(c);
            }
        });
    }
}
