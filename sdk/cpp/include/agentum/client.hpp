#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>
#include "exceptions.hpp"

namespace agentum {

using Json = nlohmann::json;

// ── HTTP transport abstraction ────────────────────────────────────────────────

/// Minimal HTTP response.
struct HttpResponse {
    int         status;
    std::string body;
};

/// Injectable HTTP transport — default uses libcurl; override in tests.
using HttpTransport = std::function<HttpResponse(
    const std::string& method,
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    const std::string& body
)>;

/// libcurl-based HTTP transport (default implementation).
HttpTransport make_curl_transport();

// ── Client ────────────────────────────────────────────────────────────────────

/**
 * Agentum API client for C++17.
 *
 * Uses libcurl for HTTP and nlohmann/json for JSON serialization.
 * The HTTP transport is injectable for testing without a network.
 *
 * @code
 * auto client = agentum::AgentumClient("http://localhost:8080");
 * auto agent  = client.register_agent({{"name","my-bot"},{"owner_email","e@e.com"},{"purpose","p"}});
 * client.set_token(agent["session_jwt"]);
 * bool ok = client.is_allowed(agent["agent_id"], "http.get", "https://api.example.com");
 * @endcode
 */
class AgentumClient {
public:
    explicit AgentumClient(
        const std::string& base_url,
        HttpTransport      transport = make_curl_transport()
    );

    // ── Auth ──────────────────────────────────────────────────────────────────
    AgentumClient& set_token(const std::string& token);
    AgentumClient& clear_token();
    std::optional<std::string> token() const;

    AgentumClient& set_api_key(const std::string& key);
    AgentumClient& clear_api_key();
    std::optional<std::string> api_key() const;

    // ── Health ────────────────────────────────────────────────────────────────
    Json health();

    // ── Agents ────────────────────────────────────────────────────────────────
    Json register_agent(const Json& attrs);
    Json get_agent(const std::string& agent_id);
    std::vector<Json> list_agents(const std::map<std::string, std::string>& query = {});
    Json update_agent(const std::string& agent_id, const Json& attrs);
    Json kill_agent(const std::string& agent_id);

    // ── Sessions ──────────────────────────────────────────────────────────────
    std::vector<Json> list_sessions(const std::map<std::string, std::string>& query = {});
    Json start_session(const std::string& agent_id);
    void end_session(const std::string& session_id);
    Json get_session(const std::string& session_id);

    // ── Policy ────────────────────────────────────────────────────────────────
    Json simulate_policy(const std::string& agent_id,
                         const std::string& action,
                         const std::string& resource);
    bool is_allowed(const std::string& agent_id,
                    const std::string& action,
                    const std::string& resource);

    // ── Audit ─────────────────────────────────────────────────────────────────
    std::vector<Json> list_audit(int limit = 100);
    void ingest_audit_event(const std::string& agent_id,
                            const std::string& session_id,
                            const std::string& event_type,
                            const std::string& outcome = "ok") noexcept;

    // ── Alerts ────────────────────────────────────────────────────────────────
    std::vector<Json> list_alerts();
    Json ack_alert(const std::string& alert_id,
                   const std::string& acked_by = "");

    // ── Vault ─────────────────────────────────────────────────────────────────
    Json issue_credential(const std::string& agent_id,
                          const std::string& service_name);
    void revoke_credential(const std::string& lease_id);

    // ── Shadow Agents ─────────────────────────────────────────────────────────
    std::vector<Json> list_shadow_agents();
    Json promote_shadow_agent(const std::string& shadow_id);

    // ── MCP Servers ───────────────────────────────────────────────────────────
    std::vector<Json> list_mcp_servers();
    Json get_mcp_server(const std::string& server_id);

    // ── HITL ──────────────────────────────────────────────────────────────────
    std::vector<Json> list_hitl_requests(const std::map<std::string, std::string>& query = {});
    Json get_hitl_request(const std::string& request_id);
    Json decide_hitl_request(const std::string& request_id,
                             const std::string& decision,
                             const std::string& reason = "");

    // ── Delegation ────────────────────────────────────────────────────────────
    Json issue_delegation(const std::string& agent_id,
                          const std::string& delegate_id,
                          const std::vector<std::string>& scope);
    Json verify_delegation(const std::string& agent_id,
                           const std::string& token);

private:
    std::string              base_url_;
    std::optional<std::string> token_;
    std::optional<std::string> api_key_;
    HttpTransport            transport_;

    std::string api_url(const std::string& path) const;
    std::map<std::string, std::string> build_headers() const;
    Json send_request(const std::string& method,
                      const std::string& url,
                      const Json& body = nullptr);
    Json get(const std::string& path,
             const std::map<std::string, std::string>& query = {});
    Json post(const std::string& path, const Json& body = nullptr);
    Json put(const std::string& path, const Json& body);
    Json delete_req(const std::string& path);

    static std::vector<Json> to_list(const Json& raw,
                                     const std::string& key = "");
};

} // namespace agentum
