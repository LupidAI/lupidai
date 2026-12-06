package io.agentum.sdk

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
private val json = Json {
    ignoreUnknownKeys = true
    isLenient          = true
    explicitNulls      = false
}

/**
 * Agentum API client for Kotlin.
 *
 * All API calls are `suspend` functions that run on `Dispatchers.IO`.
 *
 * ```kotlin
 * val client = AgentumClient("http://localhost:8080")
 * val agent  = client.registerAgent(RegisterAgentRequest(
 *     name       = "my-bot",
 *     ownerEmail = "owner@example.com",
 *     purpose    = "data processing",
 * ))
 * client.setToken(agent.sessionJwt)
 * val allowed = client.isAllowed("ag1", "http.get", "https://api.example.com")
 * ```
 */
class AgentumClient(
    private val baseUrl:    String,
    private val httpClient: OkHttpClient = defaultHttpClient(),
    private val apiKey:     String? = null,
) {
    companion object {
        private const val SDK_VERSION = "0.1.0"

        fun defaultHttpClient() = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .build()
    }

    private val tokenRef = AtomicReference<String?>(null)

    // ── Auth ──────────────────────────────────────────────────────────────────

    fun setToken(token: String) { tokenRef.set(token) }
    fun clearToken()            { tokenRef.set(null) }
    val token: String?          get() = tokenRef.get()

    // ── Internal helpers ──────────────────────────────────────────────────────

    private fun apiUrl(path: String) =
        "${baseUrl.trimEnd('/')}/api/v1/${path.trimStart('/')}"

    private fun buildRequest(method: String, url: String, body: String? = null): Request {
        val rb = when {
            body != null -> body.toRequestBody(JSON_MEDIA)
            method == "POST" || method == "PATCH" -> "".toRequestBody(JSON_MEDIA)
            else -> null
        }
        return Request.Builder()
            .url(url)
            .method(method, rb)
            .header("Accept", "application/json")
            .header("User-Agent", "agentum-kotlin-sdk/$SDK_VERSION")
            .apply { tokenRef.get()?.let { header("Authorization", "Bearer $it") } }
            .apply { apiKey?.let { header("X-API-Key", it) } }
            .build()
    }

    private suspend fun <T> execute(
        method:   String,
        url:      String,
        body:     String? = null,
        parse:    (String) -> T,
    ): T = withContext(Dispatchers.IO) {
        val req  = buildRequest(method, url, body)
        val resp: Response = httpClient.newCall(req).execute()
        resp.use {
            val raw = it.body?.string() ?: ""
            if (!it.isSuccessful) {
                val msg = runCatching {
                    json.parseToJsonElement(raw).jsonObject["error"]?.jsonPrimitive?.content
                }.getOrNull() ?: "HTTP ${it.code}"
                throw when (it.code) {
                    401  -> AgentumUnauthorizedException(msg, raw)
                    403  -> AgentumForbiddenException(msg, raw)
                    404  -> AgentumNotFoundException(msg, raw)
                    409  -> AgentumConflictException(msg, raw)
                    else -> AgentumException(msg, it.code, raw)
                }
            }
            parse(raw)
        }
    }

    private suspend inline fun <reified T> get(
        path:  String,
        query: Map<String, String?> = emptyMap(),
    ): T {
        val qs = query.entries.filter { it.value != null }
            .joinToString("&") { "${it.key}=${it.value}" }
        val url = if (qs.isEmpty()) apiUrl(path) else "${apiUrl(path)}?$qs"
        return execute("GET", url) { json.decodeFromString(it) }
    }

    private suspend inline fun <reified T> post(path: String, body: Any? = null): T {
        val bodyStr = body?.let { json.encodeToString(JsonElement.serializer(), Json.encodeToJsonElement(it as Any)) }
        return execute("POST", apiUrl(path), bodyStr) { json.decodeFromString(it) }
    }

    private suspend inline fun <reified B : Any, reified T> postTyped(path: String, body: B): T {
        val bodyStr = json.encodeToString(body)
        return execute("POST", apiUrl(path), bodyStr) { json.decodeFromString(it) }
    }

    private suspend fun postVoid(path: String, body: String? = null) {
        execute("POST", apiUrl(path), body) { }
    }

    private suspend fun deleteVoid(path: String) {
        execute("DELETE", apiUrl(path), null) { }
    }

    private suspend inline fun <reified B : Any, reified T> putTyped(path: String, body: B): T {
        val bodyStr = json.encodeToString(body)
        return execute("PUT", apiUrl(path), bodyStr) { json.decodeFromString(it) }
    }

    private suspend inline fun <reified B : Any, reified T> patchTyped(path: String, body: B): T {
        val bodyStr = json.encodeToString(body)
        return execute("PATCH", apiUrl(path), bodyStr) { json.decodeFromString(it) }
    }

    // ── Health ────────────────────────────────────────────────────────────────

    suspend fun health(): HealthResponse = withContext(Dispatchers.IO) {
        val req  = buildRequest("GET", "${baseUrl.trimEnd('/')}/health")
        val resp = httpClient.newCall(req).execute()
        resp.use { json.decodeFromString(it.body!!.string()) }
    }

    // ── Agents ────────────────────────────────────────────────────────────────

    suspend fun registerAgent(request: RegisterAgentRequest): RegisterAgentResponse =
        postTyped("agents", request)

    suspend fun getAgent(agentId: String): Agent = get("agents/$agentId")

    suspend fun listAgents(
        status: String? = null,
        team:   String? = null,
        search: String? = null,
        limit:  Int?    = null,
        offset: Int?    = null,
    ): List<Agent> {
        val q = mapOf("status" to status, "team" to team, "search" to search,
                      "limit" to limit?.toString(), "offset" to offset?.toString())
        val raw: String = execute("GET", buildQueryUrl("agents", q)) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray  -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("agents") ->
                json.decodeFromString<List<Agent>>(el["agents"]!!.toString())
            else -> emptyList()
        }
    }

    suspend fun updateAgent(agentId: String, request: UpdateAgentRequest): Agent =
        putTyped("agents/$agentId", request)

    suspend fun killAgent(agentId: String): Agent =
        execute("POST", apiUrl("agents/$agentId/kill"), "{}") { json.decodeFromString(it) }

    // ── Sessions ──────────────────────────────────────────────────────────────

    suspend fun startSession(agentId: String): Session {
        val body = """{"agent_id":"$agentId"}"""
        return execute("POST", apiUrl("sessions"), body) { json.decodeFromString(it) }
    }

    suspend fun endSession(sessionId: String): Unit =
        postVoid("sessions/$sessionId/end", "{}")

    suspend fun getSession(sessionId: String): Session = get("sessions/$sessionId")

    suspend fun listSessions(agentId: String? = null, limit: Int? = null, offset: Int? = null): List<Session> {
        val q = mapOf("agent_id" to agentId, "limit" to limit?.toString(), "offset" to offset?.toString())
        val raw: String = execute("GET", buildQueryUrl("sessions", q)) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray  -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("sessions") ->
                json.decodeFromString<List<Session>>(el["sessions"]!!.toString())
            else -> emptyList()
        }
    }

    // ── Policy ────────────────────────────────────────────────────────────────

    suspend fun simulatePolicy(agentId: String, action: String, resource: String): PolicySimulateResponse {
        val body = """{"agent_id":"$agentId","action":"$action","resource":"$resource"}"""
        return execute("POST", apiUrl("policies/simulate"), body) { json.decodeFromString(it) }
    }

    suspend fun isAllowed(agentId: String, action: String, resource: String): Boolean =
        simulatePolicy(agentId, action, resource).outcome == "Allow"

    // ── Audit ─────────────────────────────────────────────────────────────────

    suspend fun listAudit(limit: Int = 100, offset: Int? = null, agentId: String? = null): List<AuditEvent> {
        val q = mapOf("limit" to limit.toString(), "offset" to offset?.toString(), "agent_id" to agentId)
        val raw: String = execute("GET", buildQueryUrl("audit", q)) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("events") ->
                json.decodeFromString<List<AuditEvent>>(el["events"]!!.toString())
            else -> emptyList()
        }
    }

    suspend fun ingestAuditEvent(agentId: String, sessionId: String, eventType: String, outcome: String = "ok") {
        runCatching {
            val body = """{"agent_id":"$agentId","session_id":"$sessionId","event_type":"$eventType","outcome":"$outcome"}"""
            postVoid("audit/ingest", body)
        }
    }

    // ── Alerts ────────────────────────────────────────────────────────────────

    suspend fun listAlerts(severity: String? = null, agentId: String? = null, limit: Int? = null): List<Alert> {
        val q = mapOf("severity" to severity, "agent_id" to agentId, "limit" to limit?.toString())
        val raw: String = execute("GET", buildQueryUrl("alerts", q)) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("alerts") ->
                json.decodeFromString<List<Alert>>(el["alerts"]!!.toString())
            else -> emptyList()
        }
    }

    suspend fun ackAlert(alertId: String, ackedBy: String? = null): Alert {
        val body = if (ackedBy != null) """{"acked_by":"$ackedBy"}""" else """{}"""
        return execute("POST", apiUrl("alerts/$alertId/ack"), body) { json.decodeFromString(it) }
    }

    // ── Vault / Credentials ───────────────────────────────────────────────────

    suspend fun issueCredential(agentId: String, serviceName: String): CredentialLease {
        val body = """{"agent_id":"$agentId","service_name":"$serviceName"}"""
        return execute("POST", apiUrl("vault/issue"), body) { json.decodeFromString(it) }
    }

    suspend fun revokeCredential(leaseId: String): Unit =
        deleteVoid("vault/leases/$leaseId")

    // ── Shadow Agents ─────────────────────────────────────────────────────────

    suspend fun listShadowAgents(): List<ShadowAgent> {
        val raw: String = execute("GET", apiUrl("shadow")) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("shadow_agents") ->
                json.decodeFromString<List<ShadowAgent>>(el["shadow_agents"]!!.toString())
            else -> emptyList()
        }
    }

    suspend fun promoteShadowAgent(shadowId: String): Unit =
        postVoid("shadow/$shadowId/promote", "{}")

    // ── MCP Servers ───────────────────────────────────────────────────────────

    suspend fun listMcpServers(): List<McpServer> {
        val raw: String = execute("GET", apiUrl("mcp/servers")) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("servers") ->
                json.decodeFromString<List<McpServer>>(el["servers"]!!.toString())
            else -> emptyList()
        }
    }

    suspend fun getMcpServer(serverId: String): McpServer = get("mcp/servers/$serverId")

    // ── HITL (Human-in-the-Loop) ──────────────────────────────────────────────

    suspend fun listHitlRequests(): List<HitlRequest> {
        val raw: String = execute("GET", apiUrl("hitl/requests")) { it }
        val el = json.parseToJsonElement(raw)
        return when {
            el is JsonArray  -> json.decodeFromString(raw)
            el is JsonObject && el.containsKey("requests") ->
                json.decodeFromString<List<HitlRequest>>(el["requests"]!!.toString())
            else -> emptyList()
        }
    }

    suspend fun getHitlRequest(requestId: String): HitlRequest =
        get("hitl/requests/$requestId")

    suspend fun decideHitlRequest(requestId: String, decision: HitlDecision): HitlDecisionResponse =
        postTyped("hitl/requests/$requestId/decide", decision)

    // ── Delegation ────────────────────────────────────────────────────────────

    suspend fun issueDelegation(
        agentId: String, request: IssueDelegationRequest,
    ): DelegationResponse =
        postTyped("agents/$agentId/delegate", request)

    suspend fun verifyDelegation(agentId: String, token: String): DelegationVerifyResponse {
        val q = mapOf("token" to token)
        return execute("GET", buildQueryUrl("agents/$agentId/delegate/verify", q)) {
            json.decodeFromString(it)
        }
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    private fun buildQueryUrl(path: String, query: Map<String, String?>): String {
        val qs = query.entries.filter { it.value != null }
            .joinToString("&") { "${it.key}=${it.value}" }
        return if (qs.isEmpty()) apiUrl(path) else "${apiUrl(path)}?$qs"
    }
}
