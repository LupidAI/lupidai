#include "agentum/client.hpp"
#include <gtest/gtest.h>
#include <string>
#include <map>

using namespace agentum;

struct FakeTransport {
    int         status  = 200;
    std::string body    = "{}";
    std::string last_method;
    std::string last_url;
    std::map<std::string, std::string> last_headers;
    std::string last_body;

    HttpTransport make() {
        return [this](const std::string& method,
                      const std::string& url,
                      const std::map<std::string, std::string>& headers,
                      const std::string& body) -> HttpResponse {
            last_method  = method;
            last_url     = url;
            last_headers = headers;
            last_body    = body;
            return {status, this->body};
        };
    }
};

AgentumClient make_client(FakeTransport& ft, const std::string& token = "") {
    AgentumClient c("http://localhost:8080", ft.make());
    if (!token.empty()) c.set_token(token);
    return c;
}

TEST(AgentumClientTest, SetAndGetToken) {
    FakeTransport ft;
    AgentumClient c("http://localhost:8080", ft.make());
    EXPECT_FALSE(c.token().has_value());
    c.set_token("tok123");
    EXPECT_EQ(c.token().value(), "tok123");
}

TEST(AgentumClientTest, ClearToken) {
    FakeTransport ft;
    AgentumClient c("http://localhost:8080", ft.make());
    c.set_token("tok");
    c.clear_token();
    EXPECT_FALSE(c.token().has_value());
}

TEST(AgentumClientTest, BearerHeaderSentWhenTokenSet) {
    FakeTransport ft;
    ft.body = R"({"status":"ok"})";
    AgentumClient c("http://localhost:8080", ft.make());
    c.set_token("my-jwt");
    c.health();
    ASSERT_TRUE(ft.last_headers.count("Authorization"));
    EXPECT_EQ(ft.last_headers.at("Authorization"), "Bearer my-jwt");
}

TEST(AgentumClientTest, NoBearerHeaderWithoutToken) {
    FakeTransport ft;
    ft.body = R"({"status":"ok"})";
    AgentumClient c("http://localhost:8080", ft.make());
    c.health();
    EXPECT_EQ(ft.last_headers.count("Authorization"), 0u);
}

TEST(AgentumClientTest, Health) {
    FakeTransport ft;
    ft.body = R"({"status":"ok","version":"1.0.0"})";
    AgentumClient c("http://localhost:8080", ft.make());
    auto r = c.health();
    EXPECT_EQ(ft.last_url, "http://localhost:8080/health");
    EXPECT_EQ(r["status"].get<std::string>(), "ok");
}

TEST(AgentumClientTest, RegisterAgent) {
    FakeTransport ft;
    ft.body = R"({"agent_id":"a1","name":"bot"})";
    auto c = make_client(ft);
    auto r = c.register_agent({{"name","bot"},{"owner_email","x@example.com"}});
    EXPECT_EQ(ft.last_method, "POST");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/agents");
    EXPECT_EQ(r["agent_id"].get<std::string>(), "a1");
    auto sent = Json::parse(ft.last_body);
    EXPECT_EQ(sent["framework"].get<std::string>(), "agentum-cpp-sdk");
}

TEST(AgentumClientTest, GetAgent) {
    FakeTransport ft;
    ft.body = R"({"agent_id":"a1"})";
    auto c = make_client(ft);
    auto r = c.get_agent("a1");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/agents/a1");
    EXPECT_EQ(r["agent_id"].get<std::string>(), "a1");
}

TEST(AgentumClientTest, ListAgentsArrayShape) {
    FakeTransport ft;
    ft.body = R"([{"agent_id":"a1"},{"agent_id":"a2"}])";
    auto c = make_client(ft);
    auto list = c.list_agents();
    EXPECT_EQ(list.size(), 2u);
    EXPECT_EQ(list[0]["agent_id"].get<std::string>(), "a1");
}

TEST(AgentumClientTest, ListAgentsWrappedShape) {
    FakeTransport ft;
    ft.body = R"({"agents":[{"agent_id":"a1"}]})";
    auto c = make_client(ft);
    auto list = c.list_agents();
    EXPECT_EQ(list.size(), 1u);
}

TEST(AgentumClientTest, ListAgentsWithQueryParams) {
    FakeTransport ft;
    ft.body = "[]";
    auto c = make_client(ft);
    c.list_agents({{"status","active"}});
    EXPECT_NE(ft.last_url.find("status=active"), std::string::npos);
}

TEST(AgentumClientTest, UpdateAgent) {
    FakeTransport ft;
    ft.body = R"({"agent_id":"a1","name":"updated-bot"})";
    auto c = make_client(ft);
    auto r = c.update_agent("a1", {{"name","updated-bot"}});
    EXPECT_EQ(ft.last_method, "PUT");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/agents/a1");
    EXPECT_EQ(r["name"].get<std::string>(), "updated-bot");
}

TEST(AgentumClientTest, KillAgent) {
    FakeTransport ft;
    ft.body = R"({"agent_id":"a1","status":"killed"})";
    auto c = make_client(ft);
    auto r = c.kill_agent("a1");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/agents/a1/kill");
    EXPECT_EQ(r["status"].get<std::string>(), "killed");
}

TEST(AgentumClientTest, ListSessions) {
    FakeTransport ft;
    ft.body = R"([{"session_id":"s1"},{"session_id":"s2"}])";
    auto c = make_client(ft);
    auto list = c.list_sessions();
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/sessions");
    EXPECT_EQ(list.size(), 2u);
    EXPECT_EQ(list[0]["session_id"].get<std::string>(), "s1");
}

TEST(AgentumClientTest, StartSession) {
    FakeTransport ft;
    ft.body = R"({"session_id":"s1","agent_id":"a1"})";
    auto c = make_client(ft);
    auto r = c.start_session("a1");
    EXPECT_EQ(ft.last_method, "POST");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/sessions");
    auto body = Json::parse(ft.last_body);
    EXPECT_EQ(body["agent_id"].get<std::string>(), "a1");
}

TEST(AgentumClientTest, EndSession) {
    FakeTransport ft;
    ft.status = 204;
    ft.body = "";
    auto c = make_client(ft);
    EXPECT_NO_THROW(c.end_session("s1"));
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/sessions/s1/end");
}

TEST(AgentumClientTest, GetSession) {
    FakeTransport ft;
    ft.body = R"({"session_id":"s1"})";
    auto c = make_client(ft);
    auto r = c.get_session("s1");
    EXPECT_EQ(r["session_id"].get<std::string>(), "s1");
}

TEST(AgentumClientTest, SimulatePolicy) {
    FakeTransport ft;
    ft.body = R"({"outcome":"Allow","reasons":[]})";
    auto c = make_client(ft);
    auto r = c.simulate_policy("a1", "http.get", "https://api.example.com");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/policies/simulate");
    EXPECT_EQ(r["outcome"].get<std::string>(), "Allow");
}

TEST(AgentumClientTest, IsAllowedTrue) {
    FakeTransport ft;
    ft.body = R"({"outcome":"Allow"})";
    auto c = make_client(ft);
    EXPECT_TRUE(c.is_allowed("a1", "http.get", "https://api.example.com"));
}

TEST(AgentumClientTest, IsAllowedFalse) {
    FakeTransport ft;
    ft.body = R"({"outcome":"Deny"})";
    auto c = make_client(ft);
    EXPECT_FALSE(c.is_allowed("a1", "http.get", "https://api.example.com"));
}

TEST(AgentumClientTest, ListAudit) {
    FakeTransport ft;
    ft.body = R"({"events":[{"id":"e1"},{"id":"e2"}]})";
    auto c = make_client(ft);
    auto list = c.list_audit(50);
    EXPECT_EQ(list.size(), 2u);
    EXPECT_NE(ft.last_url.find("limit=50"), std::string::npos);
}

TEST(AgentumClientTest, IngestAuditEventNeverThrows) {
    FakeTransport ft;
    ft.status = 500;
    ft.body = R"({"error":"internal"})";
    auto c = make_client(ft);
    EXPECT_NO_THROW(c.ingest_audit_event("a1", "s1", "tool_call", "ok"));
}

TEST(AgentumClientTest, ListAlerts) {
    FakeTransport ft;
    ft.body = R"({"alerts":[{"alert_id":"al1"}]})";
    auto c = make_client(ft);
    auto list = c.list_alerts();
    EXPECT_EQ(list.size(), 1u);
    EXPECT_EQ(list[0]["alert_id"].get<std::string>(), "al1");
}

TEST(AgentumClientTest, AckAlert) {
    FakeTransport ft;
    ft.body = R"({"alert_id":"al1","status":"acked"})";
    auto c = make_client(ft);
    auto r = c.ack_alert("al1", "operator");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/alerts/al1/ack");
    auto body = Json::parse(ft.last_body);
    EXPECT_EQ(body["acked_by"].get<std::string>(), "operator");
}

TEST(AgentumClientTest, IssueCredential) {
    FakeTransport ft;
    ft.body = R"({"lease_id":"l1","value":"secret"})";
    auto c = make_client(ft);
    auto r = c.issue_credential("a1", "database");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/vault/issue");
    EXPECT_EQ(r["lease_id"].get<std::string>(), "l1");
}

TEST(AgentumClientTest, RevokeCredential) {
    FakeTransport ft;
    ft.status = 204;
    ft.body = "";
    auto c = make_client(ft);
    EXPECT_NO_THROW(c.revoke_credential("l1"));
    EXPECT_EQ(ft.last_method, "DELETE");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/vault/leases/l1");
}

TEST(AgentumClientTest, ListShadowAgents) {
    FakeTransport ft;
    ft.body = R"({"shadow_agents":[{"shadow_id":"sh1"}]})";
    auto c = make_client(ft);
    auto list = c.list_shadow_agents();
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/shadow");
    EXPECT_EQ(list.size(), 1u);
    EXPECT_EQ(list[0]["shadow_id"].get<std::string>(), "sh1");
}

TEST(AgentumClientTest, PromoteShadowAgent) {
    FakeTransport ft;
    ft.body = R"({"agent_id":"a1","promoted":true})";
    auto c = make_client(ft);
    auto r = c.promote_shadow_agent("sh1");
    EXPECT_EQ(ft.last_method, "POST");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/shadow/sh1/promote");
}

TEST(AgentumClientTest, ListMcpServers) {
    FakeTransport ft;
    ft.body = R"({"servers":[{"server_id":"srv1"},{"server_id":"srv2"}]})";
    auto c = make_client(ft);
    auto list = c.list_mcp_servers();
    EXPECT_EQ(list.size(), 2u);
}

TEST(AgentumClientTest, GetMcpServer) {
    FakeTransport ft;
    ft.body = R"({"server_id":"srv1","name":"My MCP"})";
    auto c = make_client(ft);
    auto r = c.get_mcp_server("srv1");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/mcp/servers/srv1");
    EXPECT_EQ(r["server_id"].get<std::string>(), "srv1");
}

TEST(AgentumClientTest, ListHitlRequests) {
    FakeTransport ft;
    ft.body = R"({"requests":[{"request_id":"req1","status":"pending"}]})";
    auto c = make_client(ft);
    auto list = c.list_hitl_requests();
    EXPECT_EQ(ft.last_method, "GET");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/hitl/requests");
    EXPECT_EQ(list.size(), 1u);
    EXPECT_EQ(list[0]["request_id"].get<std::string>(), "req1");
}

TEST(AgentumClientTest, GetHitlRequest) {
    FakeTransport ft;
    ft.body = R"({"request_id":"req1","status":"pending"})";
    auto c = make_client(ft);
    auto r = c.get_hitl_request("req1");
    EXPECT_EQ(ft.last_method, "GET");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/hitl/requests/req1");
    EXPECT_EQ(r["request_id"].get<std::string>(), "req1");
}

TEST(AgentumClientTest, DecideHitlRequest) {
    FakeTransport ft;
    ft.body = R"({"request_id":"req1","status":"approved"})";
    auto c = make_client(ft);
    auto r = c.decide_hitl_request("req1", "approve", "looks good");
    EXPECT_EQ(ft.last_method, "POST");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/hitl/requests/req1/decide");
    auto body = Json::parse(ft.last_body);
    EXPECT_EQ(body["decision"].get<std::string>(), "approve");
    EXPECT_EQ(body["reason"].get<std::string>(), "looks good");
}

TEST(AgentumClientTest, DecideHitlRequestNoReason) {
    FakeTransport ft;
    ft.body = R"({"request_id":"req1","status":"denied"})";
    auto c = make_client(ft);
    c.decide_hitl_request("req1", "deny");
    auto body = Json::parse(ft.last_body);
    EXPECT_EQ(body["decision"].get<std::string>(), "deny");
    EXPECT_FALSE(body.contains("reason"));
}

TEST(AgentumClientTest, IssueDelegation) {
    FakeTransport ft;
    ft.body = R"({"token":"deltoken","expires_at":"2099-01-01T00:00:00Z"})";
    auto c = make_client(ft);
    auto r = c.issue_delegation("a1", "a2", {"read", "audit"});
    EXPECT_EQ(ft.last_method, "POST");
    EXPECT_EQ(ft.last_url, "http://localhost:8080/api/v1/agents/a1/delegate");
    auto body = Json::parse(ft.last_body);
    EXPECT_EQ(body["delegate_id"].get<std::string>(), "a2");
    auto scope = body["scope"].get<std::vector<std::string>>();
    EXPECT_EQ(scope.size(), 2u);
    EXPECT_EQ(scope[0], "read");
}

TEST(AgentumClientTest, VerifyDelegation) {
    FakeTransport ft;
    ft.body = R"({"valid":true,"agent_id":"a1","delegate_id":"a2"})";
    auto c = make_client(ft);
    auto r = c.verify_delegation("a1", "deltoken");
    EXPECT_EQ(ft.last_method, "GET");
    EXPECT_NE(ft.last_url.find("agents/a1/delegate/verify"), std::string::npos);
    EXPECT_NE(ft.last_url.find("token=deltoken"), std::string::npos);
}

TEST(AgentumClientTest, Throws401Unauthorized) {
    FakeTransport ft;
    ft.status = 401;
    ft.body = R"({"error":"Unauthorized"})";
    auto c = make_client(ft);
    EXPECT_THROW(c.get_agent("a1"), AgentumUnauthorizedException);
}

TEST(AgentumClientTest, Throws403Forbidden) {
    FakeTransport ft;
    ft.status = 403;
    ft.body = R"({"error":"Forbidden"})";
    auto c = make_client(ft);
    EXPECT_THROW(c.get_agent("a1"), AgentumForbiddenException);
}

TEST(AgentumClientTest, Throws404NotFound) {
    FakeTransport ft;
    ft.status = 404;
    ft.body = R"({"error":"Not found"})";
    auto c = make_client(ft);
    EXPECT_THROW(c.get_agent("missing"), AgentumNotFoundException);
}

TEST(AgentumClientTest, Throws409Conflict) {
    FakeTransport ft;
    ft.status = 409;
    ft.body = R"({"error":"Conflict"})";
    auto c = make_client(ft);
    EXPECT_THROW(c.register_agent({{"name","dup"}}), AgentumConflictException);
}

TEST(AgentumClientTest, Throws500AsBase) {
    FakeTransport ft;
    ft.status = 500;
    ft.body = R"({"error":"Internal server error"})";
    auto c = make_client(ft);
    EXPECT_THROW(c.get_agent("a1"), AgentumException);
}

TEST(AgentumClientTest, ErrorMessageExtractedFromBody) {
    FakeTransport ft;
    ft.status = 404;
    ft.body = R"({"error":"agent not found"})";
    auto c = make_client(ft);
    try {
        c.get_agent("a1");
        FAIL() << "Expected AgentumNotFoundException";
    } catch (const AgentumNotFoundException& e) {
        EXPECT_STREQ(e.what(), "agent not found");
    }
}

TEST(AgentumClientTest, UserAgentHeaderAlwaysSet) {
    FakeTransport ft;
    ft.body = R"({"status":"ok"})";
    AgentumClient c("http://localhost:8080", ft.make());
    c.health();
    ASSERT_TRUE(ft.last_headers.count("User-Agent"));
    EXPECT_NE(ft.last_headers.at("User-Agent").find("agentum-cpp-sdk"), std::string::npos);
}

TEST(AgentumClientTest, ContentTypeSetOnPost) {
    FakeTransport ft;
    ft.body = R"({"agent_id":"a1"})";
    auto c = make_client(ft);
    c.register_agent({{"name","bot"}});
    ASSERT_TRUE(ft.last_headers.count("Content-Type"));
    EXPECT_EQ(ft.last_headers.at("Content-Type"), "application/json");
}

TEST(AgentumClientTest, TrailingSlashStrippedFromBaseUrl) {
    FakeTransport ft;
    ft.body = R"({"status":"ok"})";
    AgentumClient c("http://localhost:8080///", ft.make());
    c.health();
    EXPECT_EQ(ft.last_url, "http://localhost:8080/health");
}
