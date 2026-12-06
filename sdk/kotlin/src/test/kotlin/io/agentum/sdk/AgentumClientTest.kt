package io.agentum.sdk

import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import kotlin.test.*

/** Helpers */
fun mockServer(vararg responses: Pair<Int, String>): MockWebServer {
    val server = MockWebServer()
    responses.forEach { (code, body) ->
        server.enqueue(MockResponse().setResponseCode(code).setBody(body)
            .addHeader("Content-Type", "application/json"))
    }
    server.start()
    return server
}

fun client(server: MockWebServer, token: String = "test-token"): AgentumClient {
    val http = OkHttpClient()
    val c    = AgentumClient(server.url("/").toString().trimEnd('/'), http)
    if (token.isNotEmpty()) c.setToken(token)
    return c
}

// ── Fixtures ──────────────────────────────────────────────────────────────────

private val AGENT_JSON = """{"agent_id":"ag1","name":"test-bot","status":"active","owner_email":"e@e.com","purpose":"p","framework":"f","declared_tools":[],"data_classes":[],"trust_level":"medium","version":1,"created_at":"2024-01-01","updated_at":"2024-01-01"}"""
private val SESSION_JSON = """{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01","status":"active"}"""

// ── Tests ─────────────────────────────────────────────────────────────────────

class HealthTest {
    @Test fun `health returns status`() = runTest {
        val server = mockServer(200 to """{"status":"ok","version":"0.5.0"}""")
        val result = client(server).health()
        assertEquals("ok",    result.status)
        assertEquals("0.5.0", result.version)
        server.shutdown()
    }

    @Test fun `health hits health endpoint`() = runTest {
        val server = mockServer(200 to """{"status":"ok"}""")
        client(server).health()
        val req = server.takeRequest()
        assertTrue(req.path!!.endsWith("/health"))
        server.shutdown()
    }
}

class AuthTest {
    @Test fun `set token attaches authorization header`() = runTest {
        val server = mockServer(200 to AGENT_JSON)
        val c = client(server, token = "")
        c.setToken("my-jwt")
        c.getAgent("ag1")
        val req = server.takeRequest()
        assertEquals("Bearer my-jwt", req.getHeader("Authorization"))
        server.shutdown()
    }

    @Test fun `clear token removes header`() = runTest {
        val server = mockServer(200 to AGENT_JSON)
        val c = client(server, token = "initial")
        c.clearToken()
        c.getAgent("ag1")
        val req = server.takeRequest()
        assertNull(req.getHeader("Authorization"))
        server.shutdown()
    }

    @Test fun `token reflects set value`() {
        val server = MockWebServer().also { it.start() }
        val c = client(server)
        c.setToken("abc123")
        assertEquals("abc123", c.token)
        server.shutdown()
    }
}

class AgentTest {
    @Test fun `register agent returns response`() = runTest {
        val json = """{"agent_id":"ag1","name":"bot","status":"active","session_jwt":"jwt1","public_key_pem":"pem"}"""
        val server = mockServer(201 to json)
        val result = client(server).registerAgent(RegisterAgentRequest(name="bot", ownerEmail="e@e.com", purpose="p"))
        assertEquals("ag1",  result.agentId)
        assertEquals("jwt1", result.sessionJwt)
        server.shutdown()
    }

    @Test fun `get agent returns agent`() = runTest {
        val server = mockServer(200 to AGENT_JSON)
        val agent  = client(server).getAgent("ag1")
        assertEquals("ag1",      agent.agentId)
        assertEquals("test-bot", agent.name)
        assertEquals("active",   agent.status)
        server.shutdown()
    }

    @Test fun `list agents handles array shape`() = runTest {
        val json = """[{"agent_id":"a1","name":"b1","status":"active"},{"agent_id":"a2","name":"b2","status":"active"}]"""
        val server = mockServer(200 to json)
        val agents = client(server).listAgents()
        assertEquals(2,    agents.size)
        assertEquals("a1", agents[0].agentId)
        server.shutdown()
    }

    @Test fun `list agents handles object shape`() = runTest {
        val json = """{"agents":[{"agent_id":"a1","name":"b1","status":"active"}]}"""
        val server = mockServer(200 to json)
        val agents = client(server).listAgents()
        assertEquals(1,    agents.size)
        assertEquals("a1", agents[0].agentId)
        server.shutdown()
    }

    @Test fun `kill agent posts to kill endpoint`() = runTest {
        val server = mockServer(200 to AGENT_JSON)
        client(server).killAgent("ag1")
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("agents/ag1/kill"))
        assertEquals("POST", req.method)
        server.shutdown()
    }
}

class SessionTest {
    @Test fun `start session returns session`() = runTest {
        val server  = mockServer(201 to SESSION_JSON)
        val session = client(server).startSession("ag1")
        assertEquals("s1",  session.sessionId)
        assertEquals("ag1", session.agentId)
        server.shutdown()
    }

    @Test fun `end session posts to end endpoint`() = runTest {
        val server = mockServer(204 to "")
        client(server).endSession("s1")
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("sessions/s1/end"))
        server.shutdown()
    }

    @Test fun `get session returns session`() = runTest {
        val server  = mockServer(200 to SESSION_JSON)
        val session = client(server).getSession("s1")
        assertEquals("s1", session.sessionId)
        server.shutdown()
    }
}

class PolicyTest {
    @Test fun `simulate policy returns outcome`() = runTest {
        val json   = """{"outcome":"Allow","rule_id":"r1","reason":"ok"}"""
        val server = mockServer(200 to json)
        val result = client(server).simulatePolicy("ag1", "http.get", "https://example.com")
        assertEquals("Allow", result.outcome)
        assertEquals("r1",    result.ruleId)
        server.shutdown()
    }

    @Test fun `is allowed returns true on allow`() = runTest {
        val server  = mockServer(200 to """{"outcome":"Allow"}""")
        val allowed = client(server).isAllowed("ag1", "http.get", "https://example.com")
        assertTrue(allowed)
        server.shutdown()
    }

    @Test fun `is allowed returns false on deny`() = runTest {
        val server  = mockServer(200 to """{"outcome":"Deny"}""")
        val allowed = client(server).isAllowed("ag1", "http.delete", "https://example.com")
        assertFalse(allowed)
        server.shutdown()
    }
}

class AuditTest {
    @Test fun `list audit returns events`() = runTest {
        val json   = """[{"event_id":"e1","event_type":"http.get","ts":"2024-01-01","outcome":"allow","risk_score":0.1}]"""
        val server = mockServer(200 to json)
        val events = client(server).listAudit()
        assertEquals(1,    events.size)
        assertEquals("e1", events[0].eventId)
        server.shutdown()
    }

    @Test fun `ingest audit event never throws`() = runTest {
        val server = mockServer(500 to """{"error":"boom"}""")
        client(server).ingestAuditEvent("ag1", "s1", "custom.event") // must not throw
        server.shutdown()
    }
}

class AlertTest {
    @Test fun `list alerts returns alerts`() = runTest {
        val json   = """[{"alert_id":"al1","agent_id":"ag1","alert_type":"anomaly","severity":"high","title":"Anomaly","acked":false,"ts":"2024-01-01"}]"""
        val server = mockServer(200 to json)
        val alerts = client(server).listAlerts()
        assertEquals(1,        alerts.size)
        assertEquals("al1",    alerts[0].alertId)
        assertEquals("Anomaly",alerts[0].title)
        server.shutdown()
    }

    @Test fun `ack alert posts to ack endpoint`() = runTest {
        val json   = """{"alert_id":"al1","agent_id":"ag1","alert_type":"anomaly","severity":"high","title":"Anomaly","acked":true,"ts":"2024-01-01"}"""
        val server = mockServer(200 to json)
        val alert  = client(server).ackAlert("al1", "operator@example.com")
        val req    = server.takeRequest()
        assertTrue(req.path!!.contains("alerts/al1/ack"))
        assertTrue(alert.acked)
        server.shutdown()
    }
}

class VaultTest {
    @Test fun `issue credential returns lease`() = runTest {
        val json   = """{"lease_id":"l1","agent_id":"ag1","service_name":"stripe","value":"sk_test_123","expires_at":"2024-01-01T01:00:00Z"}"""
        val server = mockServer(201 to json)
        val lease  = client(server).issueCredential("ag1", "stripe")
        assertEquals("l1",          lease.leaseId)
        assertEquals("sk_test_123", lease.value)
        server.shutdown()
    }

    @Test fun `revoke credential sends DELETE to vault leases endpoint`() = runTest {
        val server = mockServer(204 to "")
        client(server).revokeCredential("l1")
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("vault/leases/l1"), "path should be vault/leases/l1 but was ${req.path}")
        assertEquals("DELETE", req.method)
        server.shutdown()
    }
}

class ShadowAgentTest {
    @Test fun `list shadow agents returns list`() = runTest {
        val json   = """[{"shadow_id":"sh1","source_ip":"10.0.0.1","detected_framework":"langchain","first_seen":"2024-01-01","last_seen":"2024-01-01","request_count":5,"promoted":false}]"""
        val server = mockServer(200 to json)
        val agents = client(server).listShadowAgents()
        assertEquals(1,          agents.size)
        assertEquals("sh1",      agents[0].shadowId)
        assertEquals("langchain",agents[0].detectedFramework)
        server.shutdown()
    }

    @Test fun `list shadow agents calls shadow path not agents shadow`() = runTest {
        val server = mockServer(200 to "[]")
        client(server).listShadowAgents()
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("/shadow"), "path should contain /shadow but was ${req.path}")
        assertFalse(req.path!!.contains("/agents/shadow"), "path must not be /agents/shadow but was ${req.path}")
        server.shutdown()
    }
}

class HitlTest {
    @Test fun `list hitl requests calls GET hitl requests`() = runTest {
        val json   = """[{"request_id":"hr1","agent_id":"ag1","action":"delete","resource":"/data","status":"pending","created_at":"2024-01-01"}]"""
        val server = mockServer(200 to json)
        val requests = client(server).listHitlRequests()
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("hitl/requests"), "path should contain hitl/requests but was ${req.path}")
        assertEquals("GET", req.method)
        assertEquals(1, requests.size)
        assertEquals("hr1", requests[0].requestId)
        server.shutdown()
    }

    @Test fun `get hitl request calls GET hitl requests id`() = runTest {
        val json   = """{"request_id":"hr1","agent_id":"ag1","action":"delete","resource":"/data","status":"pending","created_at":"2024-01-01"}"""
        val server = mockServer(200 to json)
        val result = client(server).getHitlRequest("hr1")
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("hitl/requests/hr1"), "path should contain hitl/requests/hr1 but was ${req.path}")
        assertEquals("hr1", result.requestId)
        server.shutdown()
    }

    @Test fun `decide hitl request posts to decide endpoint`() = runTest {
        val json   = """{"request_id":"hr1","status":"approved","decided_by":"op1","decision_reason":null,"decided_at":"2024-01-01T00:00:00Z"}"""
        val server = mockServer(200 to json)
        val result = client(server).decideHitlRequest("hr1", HitlDecision(decision = "approve"))
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("hitl/requests/hr1/decide"), "path should contain decide but was ${req.path}")
        assertEquals("POST", req.method)
        assertEquals("approved", result.status)
        server.shutdown()
    }
}

class DelegationTest {
    @Test fun `issue delegation posts to agents agentId delegate`() = runTest {
        val json   = """{"delegation_token":"tok.del","expires_at":"2024-01-01T01:00:00Z"}"""
        val server = mockServer(200 to json)
        val result = client(server).issueDelegation(
            "ag-delegator",
            IssueDelegationRequest(delegateId = "ag-delegate", scope = listOf("read:data")),
        )
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("agents/ag-delegator/delegate"), "path should be agents/ag-delegator/delegate but was ${req.path}")
        assertEquals("POST", req.method)
        assertEquals("tok.del", result.delegationToken)
        server.shutdown()
    }

    @Test fun `verify delegation calls GET agents agentId delegate verify`() = runTest {
        val json   = """{"valid":true,"scope":["read:data"]}"""
        val server = mockServer(200 to json)
        val result = client(server).verifyDelegation("ag-delegator", "tok.del")
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("agents/ag-delegator/delegate/verify"), "path should contain verify but was ${req.path}")
        assertTrue(req.path!!.contains("token=tok.del"), "query should contain token but was ${req.path}")
        assertEquals("GET", req.method)
        assertTrue(result.valid)
        server.shutdown()
    }
}

class SessionListTest {
    @Test fun `list sessions calls GET sessions`() = runTest {
        val json   = """[{"session_id":"s1","agent_id":"ag1","jwt":"tok","started_at":"2024-01-01","status":"active"}]"""
        val server = mockServer(200 to json)
        val sessions = client(server).listSessions()
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("/sessions"), "path should contain /sessions but was ${req.path}")
        assertEquals("GET", req.method)
        assertEquals(1, sessions.size)
        assertEquals("s1", sessions[0].sessionId)
        server.shutdown()
    }
}

class UpdateAgentTest {
    @Test fun `update agent sends PUT to agents id`() = runTest {
        val server = mockServer(200 to AGENT_JSON)
        client(server).updateAgent("ag1", UpdateAgentRequest(purpose = "new purpose"))
        val req = server.takeRequest()
        assertTrue(req.path!!.contains("agents/ag1"), "path should be agents/ag1 but was ${req.path}")
        assertEquals("PUT", req.method)
        server.shutdown()
    }
}

class McpServerTest {
    @Test fun `list mcp servers returns list`() = runTest {
        val json    = """[{"server_id":"sv1","name":"filesystem","url":"stdio://fs","status":"active"}]"""
        val server  = mockServer(200 to json)
        val servers = client(server).listMcpServers()
        assertEquals(1,            servers.size)
        assertEquals("sv1",        servers[0].serverId)
        assertEquals("filesystem", servers[0].name)
        server.shutdown()
    }
}

class ErrorHandlingTest {
    @Test fun `throws unauthorized on 401`() = runTest {
        val server = mockServer(401 to """{"error":"unauthorized"}""")
        assertFailsWith<AgentumUnauthorizedException> { client(server).getAgent("ag1") }
        server.shutdown()
    }

    @Test fun `throws forbidden on 403`() = runTest {
        val server = mockServer(403 to """{"error":"forbidden"}""")
        assertFailsWith<AgentumForbiddenException> { client(server).getAgent("ag1") }
        server.shutdown()
    }

    @Test fun `throws not found on 404`() = runTest {
        val server = mockServer(404 to """{"error":"not found"}""")
        assertFailsWith<AgentumNotFoundException> { client(server).getAgent("ag1") }
        server.shutdown()
    }

    @Test fun `throws conflict on 409`() = runTest {
        val server = mockServer(409 to """{"error":"conflict"}""")
        assertFailsWith<AgentumConflictException> {
            client(server).registerAgent(RegisterAgentRequest(name="dup",ownerEmail="e@e.com",purpose="p"))
        }
        server.shutdown()
    }

    @Test fun `throws server error on 500`() = runTest {
        val server = mockServer(500 to """{"error":"boom"}""")
        assertFailsWith<AgentumException> { client(server).getAgent("ag1") }
        server.shutdown()
    }

    @Test fun `exception message extracts error field`() = runTest {
        val server = mockServer(404 to """{"error":"specific message"}""")
        val ex = assertFailsWith<AgentumNotFoundException> { client(server).getAgent("ag1") }
        assertContains(ex.message ?: "", "specific message")
        server.shutdown()
    }
}
