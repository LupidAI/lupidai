#include "agentum/client.hpp"

#include <curl/curl.h>
#include <sstream>
#include <stdexcept>

namespace agentum {

// ── libcurl transport ─────────────────────────────────────────────────────────

namespace {
size_t write_callback(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* buf = static_cast<std::string*>(userdata);
    buf->append(ptr, size * nmemb);
    return size * nmemb;
}
} // namespace

HttpTransport make_curl_transport() {
    return [](const std::string& method,
              const std::string& url,
              const std::map<std::string, std::string>& headers,
              const std::string& body) -> HttpResponse {

        CURL* curl = curl_easy_init();
        if (!curl) throw AgentumException("Failed to initialize libcurl");

        std::string response_body;
        long http_code = 0;

        curl_slist* header_list = nullptr;
        for (auto& [k, v] : headers)
            header_list = curl_slist_append(header_list, (k + ": " + v).c_str());

        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response_body);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 15L);

        if (method == "POST" || method == "PATCH" || method == "PUT") {
            if (method == "POST") curl_easy_setopt(curl, CURLOPT_POST, 1L);
            else                  curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
            curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)body.size());
        } else if (method == "DELETE") {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, "DELETE");
        }

        CURLcode res = curl_easy_perform(curl);
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);

        curl_slist_free_all(header_list);
        curl_easy_cleanup(curl);

        if (res != CURLE_OK)
            throw AgentumException(std::string("Network error: ") + curl_easy_strerror(res));

        return {static_cast<int>(http_code), response_body};
    };
}

// ── AgentumClient implementation ──────────────────────────────────────────────

AgentumClient::AgentumClient(const std::string& base_url, HttpTransport transport)
    : transport_(std::move(transport))
{
    base_url_ = base_url;
    while (!base_url_.empty() && base_url_.back() == '/')
        base_url_.pop_back();
}

AgentumClient& AgentumClient::set_token(const std::string& token) {
    token_ = token;
    return *this;
}

AgentumClient& AgentumClient::clear_token() {
    token_.reset();
    return *this;
}

std::optional<std::string> AgentumClient::token() const {
    return token_;
}

AgentumClient& AgentumClient::set_api_key(const std::string& key) {
    api_key_ = key;
    return *this;
}

AgentumClient& AgentumClient::clear_api_key() {
    api_key_.reset();
    return *this;
}

std::optional<std::string> AgentumClient::api_key() const {
    return api_key_;
}

std::string AgentumClient::api_url(const std::string& path) const {
    std::string p = path;
    if (!p.empty() && p.front() == '/') p = p.substr(1);
    return base_url_ + "/api/v1/" + p;
}

std::map<std::string, std::string> AgentumClient::build_headers() const {
    std::map<std::string, std::string> h;
    h["Accept"]     = "application/json";
    h["User-Agent"] = "agentum-cpp-sdk/0.1.0";
    if (token_) h["Authorization"] = "Bearer " + *token_;
    if (api_key_) h["X-API-Key"] = *api_key_;
    return h;
}

Json AgentumClient::send_request(const std::string& method, const std::string& url, const Json& body) {
    auto headers = build_headers();
    std::string body_str;
    if (!body.is_null()) {
        body_str = body.dump();
        headers["Content-Type"] = "application/json";
    }

    auto resp = transport_(method, url, headers, body_str);

    Json decoded;
    if (!resp.body.empty()) {
        try { decoded = Json::parse(resp.body); }
        catch (...) { decoded = nullptr; }
    }

    if (resp.status >= 200 && resp.status < 300) {
        return decoded.is_null() ? Json::object() : decoded;
    }

    std::string msg = "HTTP " + std::to_string(resp.status);
    if (decoded.is_object() && decoded.contains("error"))
        msg = decoded["error"].get<std::string>();

    switch (resp.status) {
        case 401: throw AgentumUnauthorizedException(msg, resp.body);
        case 403: throw AgentumForbiddenException(msg, resp.body);
        case 404: throw AgentumNotFoundException(msg, resp.body);
        case 409: throw AgentumConflictException(msg, resp.body);
        default:  throw AgentumException(msg, resp.status, resp.body);
    }
}

Json AgentumClient::get(const std::string& path, const std::map<std::string, std::string>& query) {
    std::string url = api_url(path);
    if (!query.empty()) {
        url += "?";
        bool first = true;
        for (auto& [k, v] : query) {
            if (!first) url += "&";
            url += k + "=" + v;
            first = false;
        }
    }
    return send_request("GET", url);
}

Json AgentumClient::post(const std::string& path, const Json& body) {
    return send_request("POST", api_url(path), body.is_null() ? Json::object() : body);
}

Json AgentumClient::put(const std::string& path, const Json& body) {
    return send_request("PUT", api_url(path), body);
}

Json AgentumClient::delete_req(const std::string& path) {
    return send_request("DELETE", api_url(path));
}

std::vector<Json> AgentumClient::to_list(const Json& raw, const std::string& key) {
    if (raw.is_array()) {
        return raw.get<std::vector<Json>>();
    }
    if (raw.is_object() && !key.empty() && raw.contains(key)) {
        return raw[key].get<std::vector<Json>>();
    }
    return {};
}

// ── Health ────────────────────────────────────────────────────────────────────

Json AgentumClient::health() {
    auto url = base_url_ + "/health";
    return send_request("GET", url);
}

// ── Agents ────────────────────────────────────────────────────────────────────

Json AgentumClient::register_agent(const Json& attrs) {
    Json body = {
        {"framework",      "agentum-cpp-sdk"},
        {"declared_tools", Json::array()},
        {"data_classes",   Json::array()}
    };
    for (auto& [k, v] : attrs.items()) body[k] = v;
    return post("agents", body);
}

Json AgentumClient::get_agent(const std::string& agent_id) {
    return get("agents/" + agent_id);
}

std::vector<Json> AgentumClient::list_agents(const std::map<std::string, std::string>& query) {
    auto raw = get("agents", query);
    return to_list(raw, "agents");
}

Json AgentumClient::update_agent(const std::string& agent_id, const Json& attrs) {
    return put("agents/" + agent_id, attrs);
}

Json AgentumClient::kill_agent(const std::string& agent_id) {
    return post("agents/" + agent_id + "/kill");
}

// ── Sessions ──────────────────────────────────────────────────────────────────

std::vector<Json> AgentumClient::list_sessions(const std::map<std::string, std::string>& query) {
    auto raw = get("sessions", query);
    return to_list(raw, "sessions");
}

Json AgentumClient::start_session(const std::string& agent_id) {
    return post("sessions", {{"agent_id", agent_id}});
}

void AgentumClient::end_session(const std::string& session_id) {
    post("sessions/" + session_id + "/end");
}

Json AgentumClient::get_session(const std::string& session_id) {
    return get("sessions/" + session_id);
}

// ── Policy ────────────────────────────────────────────────────────────────────

Json AgentumClient::simulate_policy(const std::string& agent_id,
                                    const std::string& action,
                                    const std::string& resource) {
    return post("policies/simulate",
        {{"agent_id", agent_id}, {"action", action}, {"resource", resource}});
}

bool AgentumClient::is_allowed(const std::string& agent_id,
                               const std::string& action,
                               const std::string& resource) {
    auto result = simulate_policy(agent_id, action, resource);
    return result.value("outcome", "") == "Allow";
}

// ── Audit ─────────────────────────────────────────────────────────────────────

std::vector<Json> AgentumClient::list_audit(int limit) {
    auto raw = get("audit", {{"limit", std::to_string(limit)}});
    return to_list(raw, "events");
}

void AgentumClient::ingest_audit_event(const std::string& agent_id,
                                       const std::string& session_id,
                                       const std::string& event_type,
                                       const std::string& outcome) noexcept {
    try {
        post("audit/ingest",
            {{"agent_id", agent_id}, {"session_id", session_id},
             {"event_type", event_type}, {"outcome", outcome}});
    } catch (...) {
        // Audit must never block the agent
    }
}

// ── Alerts ────────────────────────────────────────────────────────────────────

std::vector<Json> AgentumClient::list_alerts() {
    auto raw = get("alerts");
    return to_list(raw, "alerts");
}

Json AgentumClient::ack_alert(const std::string& alert_id, const std::string& acked_by) {
    Json body = acked_by.empty() ? Json::object() : Json{{"acked_by", acked_by}};
    return post("alerts/" + alert_id + "/ack", body);
}

// ── Vault ─────────────────────────────────────────────────────────────────────

Json AgentumClient::issue_credential(const std::string& agent_id,
                                     const std::string& service_name) {
    return post("vault/issue",
        {{"agent_id", agent_id}, {"service_name", service_name}});
}

void AgentumClient::revoke_credential(const std::string& lease_id) {
    delete_req("vault/leases/" + lease_id);
}

// ── Shadow Agents ─────────────────────────────────────────────────────────────

std::vector<Json> AgentumClient::list_shadow_agents() {
    auto raw = get("shadow");
    return to_list(raw, "shadow_agents");
}

Json AgentumClient::promote_shadow_agent(const std::string& shadow_id) {
    return post("shadow/" + shadow_id + "/promote");
}

// ── MCP Servers ───────────────────────────────────────────────────────────────

std::vector<Json> AgentumClient::list_mcp_servers() {
    auto raw = get("mcp/servers");
    return to_list(raw, "servers");
}

Json AgentumClient::get_mcp_server(const std::string& server_id) {
    return get("mcp/servers/" + server_id);
}

// ── HITL ──────────────────────────────────────────────────────────────────────

std::vector<Json> AgentumClient::list_hitl_requests(const std::map<std::string, std::string>& query) {
    auto raw = get("hitl/requests", query);
    return to_list(raw, "requests");
}

Json AgentumClient::get_hitl_request(const std::string& request_id) {
    return get("hitl/requests/" + request_id);
}

Json AgentumClient::decide_hitl_request(const std::string& request_id,
                                        const std::string& decision,
                                        const std::string& reason) {
    Json body = {{"decision", decision}};
    if (!reason.empty()) body["reason"] = reason;
    return post("hitl/requests/" + request_id + "/decide", body);
}

// ── Delegation ────────────────────────────────────────────────────────────────

Json AgentumClient::issue_delegation(const std::string& agent_id,
                                     const std::string& delegate_id,
                                     const std::vector<std::string>& scope) {
    Json body = {
        {"delegate_id", delegate_id},
        {"scope",       scope}
    };
    return post("agents/" + agent_id + "/delegate", body);
}

Json AgentumClient::verify_delegation(const std::string& agent_id,
                                      const std::string& token) {
    return get("agents/" + agent_id + "/delegate/verify", {{"token", token}});
}

} // namespace agentum
