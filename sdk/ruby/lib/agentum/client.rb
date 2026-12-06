# frozen_string_literal: true

require "json"
require "net/http"
require "uri"
require_relative "errors"

module Agentum
  # HTTP client for the Agentum Agentic IAM platform.
  #
  # @example Quick start
  #   client = Agentum::Client.new("http://localhost:7071")
  #   agent  = client.register_agent(
  #     name: "my-bot", owner_email: "owner@example.com", purpose: "data processing"
  #   )
  #   client.token = agent[:session_jwt]
  #   allowed = client.allowed?(agent[:agent_id], "http.get", "https://api.example.com")
  class Client
    VERSION    = "0.1.0"
    USER_AGENT = "agentum-ruby-sdk/#{VERSION}"

    attr_accessor :token
    attr_reader   :base_url

    # @param base_url [String] Agentum API root URL, e.g. "http://localhost:7071"
    # @param token    [String, nil] Optional Bearer JWT
    # @param timeout  [Integer] Per-request timeout in seconds (default: 15)
    # @param api_key  [String, nil] Optional API key sent as X-API-Key header
    def initialize(base_url, token: nil, timeout: 15, api_key: nil)
      @base_url = base_url.chomp("/")
      @token    = token
      @timeout  = timeout
      @api_key  = api_key
    end

    # ── Health ──────────────────────────────────────────────────────────────

    # @return [Hash] Health payload, e.g. {status: "ok"}
    def health
      http_get("/health")
    end

    # ── Agents ──────────────────────────────────────────────────────────────

    # Register a new agent.
    #
    # @param name         [String]
    # @param owner_email  [String]
    # @param purpose      [String]
    # @param owner_team   [String, nil]
    # @param framework    [String] defaults to "agentum-ruby-sdk"
    # @param declared_tools [Array<String>]
    # @param data_classes   [Array<String>]
    # @param trust_level    [String] "low" | "medium" | "high"
    # @return [Hash] agent_id, name, status, public_key_pem, session_jwt
    def register_agent(name:, owner_email:, purpose:, owner_team: nil,
                       framework: "agentum-ruby-sdk",
                       declared_tools: [], data_classes: [], trust_level: nil)
      body = {
        name:, owner_email:, purpose:,
        framework:, declared_tools:, data_classes:
      }
      body[:owner_team]  = owner_team  if owner_team
      body[:trust_level] = trust_level if trust_level
      api_post("/api/v1/agents", body)
    end

    # @param agent_id [String]
    # @return [Hash]
    def get_agent(agent_id)
      api_get("/api/v1/agents/#{agent_id}")
    end

    # Update mutable fields on an existing agent.
    #
    # @param agent_id [String]
    # @param attrs [Hash]
    # @return [Hash]
    def update_agent(agent_id, **attrs)
      api_put("/api/v1/agents/#{agent_id}", attrs)
    end

    # List agents with optional filters.
    #
    # @param status [String, nil]
    # @param team   [String, nil]
    # @param search [String, nil]
    # @param limit  [Integer, nil]
    # @param offset [Integer, nil]
    # @return [Array<Hash>]
    def list_agents(status: nil, team: nil, search: nil, limit: nil, offset: nil)
      params = {}
      params[:status] = status if status
      params[:team]   = team   if team
      params[:search] = search if search
      params[:limit]  = limit  if limit
      params[:offset] = offset if offset
      result = api_get("/api/v1/agents", params)
      result.is_a?(Array) ? result : Array(result[:agents] || result["agents"])
    end

    # Trigger the kill-switch for an agent.
    # @return [Hash] updated agent record
    def kill_agent(agent_id)
      api_post("/api/v1/agents/#{agent_id}/kill")
    end

    # ── Sessions ─────────────────────────────────────────────────────────────

    # @return [Hash] session_id, agent_id, jwt, started_at
    def start_session(agent_id)
      api_post("/api/v1/sessions", { agent_id: })
    end

    # @return [nil]
    def end_session(session_id)
      api_post("/api/v1/sessions/#{session_id}/end")
      nil
    end

    # @return [Hash]
    def get_session(session_id)
      api_get("/api/v1/sessions/#{session_id}")
    end

    # ── Policy ────────────────────────────────────────────────────────────────

    # Simulate a Cedar policy decision.
    #
    # @return [Hash] {outcome: "Allow"|"Deny", rule_id:, reason:}
    def simulate_policy(agent_id, action, resource)
      api_post("/api/v1/policies/simulate", {
        agent_id:, action:, resource:
      })
    end

    # @return [Boolean]
    def allowed?(agent_id, action, resource)
      simulate_policy(agent_id, action, resource)[:outcome] == "Allow"
    end

    # ── Audit ─────────────────────────────────────────────────────────────────

    # @param limit [Integer]
    # @return [Array<Hash>]
    def list_audit(limit: 100)
      result = api_get("/api/v1/audit", { limit: })
      result.is_a?(Array) ? result : Array(result[:events] || result["events"])
    end

    # Best-effort audit event ingestion. Never raises.
    def ingest_audit_event(agent_id:, session_id:, event_type:, outcome: "ok", **extra)
      api_post("/api/v1/audit/ingest", {
        agent_id:, session_id:, event_type:, outcome:, **extra
      })
    rescue StandardError
      nil # audit must never block the agent
    end

    # ── Alerts ────────────────────────────────────────────────────────────────

    # @return [Array<Hash>]
    def list_alerts
      result = api_get("/api/v1/alerts")
      result.is_a?(Array) ? result : Array(result[:alerts] || result["alerts"])
    end

    # @return [Hash] updated alert
    def ack_alert(alert_id, acked_by: nil)
      body = acked_by.nil? ? {} : { acked_by: acked_by }
      api_post("/api/v1/alerts/#{alert_id}/ack", body)
    end

    # ── Vault / Credentials ───────────────────────────────────────────────────

    # @return [Hash] lease_id, value, expires_at
    def issue_credential(agent_id, service_name)
      api_post("/api/v1/vault/issue", { agent_id:, service_name: })
    end

    # @return [nil]
    def revoke_credential(lease_id)
      api_delete("/api/v1/vault/leases/#{lease_id}")
      nil
    end

    # ── Shadow Agents ─────────────────────────────────────────────────────────

    # @return [Array<Hash>]
    def list_shadow_agents
      result = api_get("/api/v1/shadow")
      result.is_a?(Array) ? result : Array(result[:shadow_agents] || result["shadow_agents"])
    end

    # Promote a shadow agent to a registered agent.
    # @return [Hash]
    def promote_shadow_agent(shadow_id)
      api_post("/api/v1/shadow/#{shadow_id}/promote")
    end

    # ── MCP Servers ───────────────────────────────────────────────────────────

    # @return [Array<Hash>]
    def list_mcp_servers
      result = api_get("/api/v1/mcp/servers")
      result.is_a?(Array) ? result : Array(result[:servers] || result["servers"])
    end

    # ── Sessions ─────────────────────────────────────────────────────────────

    # List all sessions.
    # @return [Array<Hash>]
    def list_sessions
      result = api_get("/api/v1/sessions")
      result.is_a?(Array) ? result : Array(result[:sessions] || result["sessions"])
    end

    # ── HITL ──────────────────────────────────────────────────────────────────

    # List pending HITL requests.
    # @return [Array<Hash>]
    def list_hitl_requests
      result = api_get("/api/v1/hitl/requests")
      result.is_a?(Array) ? result : Array(result[:requests] || result["requests"])
    end

    # Get a single HITL request by ID.
    # @return [Hash]
    def get_hitl_request(request_id)
      api_get("/api/v1/hitl/requests/#{request_id}")
    end

    # Decide (approve or deny) a HITL request.
    #
    # @param request_id [String]
    # @param decision   [String] "approve" or "deny"
    # @param reason     [String, nil] optional reason
    # @return [Hash]
    def decide_hitl_request(request_id, decision, reason: nil)
      body = { decision: decision }
      body[:reason] = reason if reason
      api_post("/api/v1/hitl/requests/#{request_id}/decide", body)
    end

    # ── Delegation ────────────────────────────────────────────────────────────

    # @return [Hash] {delegation_token:, expires_at:}
    def issue_delegation(agent_id:, delegate_id:, scope:)
      api_post("/api/v1/agents/#{agent_id}/delegate", {
        delegate_id: delegate_id, scope: scope
      })
    end

    # Verify a delegation token for an agent.
    # @return [Hash]
    def verify_delegation(agent_id, token)
      api_get("/api/v1/agents/#{agent_id}/delegate/verify", { token: token })
    end

    private

    def http_get(path)
      uri = URI.parse("#{@base_url}#{path}")
      perform_request(Net::HTTP::Get.new(uri), uri)
    end

    def api_get(path, params = {})
      uri = URI.parse("#{@base_url}#{path}")
      unless params.empty?
        uri.query = URI.encode_www_form(params.reject { |_, v| v.nil? })
      end
      perform_request(Net::HTTP::Get.new(uri), uri)
    end

    def api_post(path, body = nil)
      uri = URI.parse("#{@base_url}#{path}")
      req = Net::HTTP::Post.new(uri)
      req["Content-Type"] = "application/json"
      req.body = body ? body.to_json : "{}"
      perform_request(req, uri)
    end

    def api_put(path, body = nil)
      uri = URI.parse("#{@base_url}#{path}")
      req = Net::HTTP::Put.new(uri)
      req["Content-Type"] = "application/json"
      req.body = body ? body.to_json : "{}"
      perform_request(req, uri)
    end

    def api_delete(path)
      uri = URI.parse("#{@base_url}#{path}")
      req = Net::HTTP::Delete.new(uri)
      perform_request(req, uri)
    end

    def perform_request(req, uri)
      req["Accept"]     = "application/json"
      req["User-Agent"] = USER_AGENT
      req["Authorization"] = "Bearer #{@token}" if @token
      req["X-API-Key"] = @api_key if @api_key

      http = Net::HTTP.new(uri.hostname, uri.port)
      http.use_ssl      = uri.scheme == "https"
      http.open_timeout = @timeout
      http.read_timeout = @timeout

      response = http.request(req)
      handle_response(response)
    rescue Net::OpenTimeout, Net::ReadTimeout, Errno::ECONNREFUSED => e
      raise NetworkError, "Network error: #{e.message}"
    end

    def handle_response(response)
      code = response.code.to_i
      body = response.body.to_s

      return nil if code == 204 || body.empty?

      parsed = begin
        raw = JSON.parse(body, symbolize_names: true)
        raw
      rescue JSON::ParserError
        body
      end

      return parsed if code < 300

      msg = parsed.is_a?(Hash) ? (parsed[:error] || parsed["error"] || body) : body

      raise case code
            when 401 then UnauthorizedError.new(msg, status_code: code, response_body: body)
            when 403 then ForbiddenError.new(msg, status_code: code, response_body: body)
            when 404 then NotFoundError.new(msg, status_code: code, response_body: body)
            when 409 then ConflictError.new(msg, status_code: code, response_body: body)
            else          ApiError.new(msg, status_code: code, response_body: body)
            end
    end
  end
end
