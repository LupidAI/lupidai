#pragma once

#include "exceptions.hpp"
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

// nlohmann/json — fetched by CMake FetchContent
#include <nlohmann/json.hpp>

namespace agentum {

using Json = nlohmann::json;

struct HttpResponse {
    int         status;
    std::string body;
};

// Injectable transport: swap libcurl for a lambda in tests
using HttpTransport = std::function<HttpResponse(
    const std::string& method,
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    const std::string& body
)>;

HttpTransport make_curl_transport();

class AgentumClient {
public:
    explicit AgentumClient(const std::string& base_url,
                           HttpTransport transport = make_curl_transport());

    AgentumClient& set_token(const std::string& token);
    AgentumClient& clear_token();
    std::optional<std::string> token() const;

    // Health
    Json health();

    // Agents
    Json register_agent(const Json& attrs);
    Json get_agent(const std::string& agent_id);
    std::vector<Json> list_agents(const std::map<std::string, std::string>& query = {});
    Json kill_agent(const std::string& agent_id);

    // Sessions
    Json start_session(const std::string& agent_id);
    void end_session(const std::string& session_id);
    Json get_session(const std::string& session_id);

    // Policy
    Json simulate_policy(const std::string& agent_id,
                         const std::string& action,
                         const std::string& resource);
    bool is_allowed(const std::string& agent_id,
                    const std::string& action,
                    const std::string& resource);

    // Audit
    std::vector<Json> list_audit(int limit = 100);
    void ingest_audit_event(const std::string& agent_id,
                            const std::string& session_id,
                            const std::string& event_type,
                            const std::string& outcome) noexcept;

    // Alerts
    std::vector<Json> list_alerts();
    Json ack_alert(const std::string& alert_id, const std::string& acked_by = {});

    // Vault
    Json issue_credential(const std::string& agent_id, const std::string& service_name);
    void revoke_credential(const std::string& lease_id);

    // Shadow Agents
    std::vector<Json> list_shadow_agents();

    // MCP Servers
    std::vector<Json> list_mcp_servers();
    Json get_mcp_server(const std::string& server_id);

    // HITL
    Json request_approval(const std::string& agent_id,
                          const std::string& session_id,
                          const std::string& action,
                          const std::string& resource,
                          const std::string& reason = {});

    // Delegation
    Json issue_delegation(const std::string& delegator_agent_id,
                          const std::string& delegate_agent_id,
                          const std::vector<std::string>& scope,
                          int ttl_seconds = 0);

private:
    std::string base_url_;
    HttpTransport transport_;
    std::optional<std::string> token_;

    std::string api_url(const std::string& path) const;
    std::map<std::string, std::string> build_headers() const;
    Json send_request(const std::string& method, const std::string& url,
                      const Json& body = nullptr);
    Json get(const std::string& path,
             const std::map<std::string, std::string>& query = {});
    Json post(const std::string& path, const Json& body = nullptr);
    Json patch(const std::string& path, const Json& body);
    static std::vector<Json> to_list(const Json& raw, const std::string& key);
};

} // namespace agentum
