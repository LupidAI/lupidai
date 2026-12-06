# frozen_string_literal: true

require "minitest/autorun"
require "webmock/minitest"
require_relative "../lib/agentum"

BASE = "http://localhost:7071"

def json_response(body, status: 200)
  { status: status, headers: { "Content-Type" => "application/json" }, body: body.to_json }
end

describe Agentum::Client do
  before do
    @client = Agentum::Client.new(BASE)
  end

  # ── Constructor ─────────────────────────────────────────────────────────────

  it "initializes with a base URL" do
    assert_equal BASE, @client.base_url
  end

  it "starts with nil token" do
    assert_nil @client.token
  end

  it "strips trailing slash from base URL" do
    c = Agentum::Client.new("#{BASE}/")
    assert_equal BASE, c.base_url
  end

  it "accepts initial token" do
    c = Agentum::Client.new(BASE, token: "my-jwt")
    assert_equal "my-jwt", c.token
  end

  # ── Health ──────────────────────────────────────────────────────────────────

  it "calls /health and parses response" do
    stub_request(:get, "#{BASE}/health")
      .to_return(json_response({ status: "ok" }))
    result = @client.health
    assert_equal "ok", result[:status]
  end

  # ── Register agent ──────────────────────────────────────────────────────────

  it "registers an agent and returns details" do
    payload = {
      agent_id: "a-uuid", name: "test-bot", status: "active",
      public_key_pem: "---PEM---", session_jwt: "jwt.tok.en"
    }
    stub_request(:post, "#{BASE}/api/v1/agents")
      .to_return(json_response(payload, status: 201))

    result = @client.register_agent(
      name: "test-bot", owner_email: "owner@example.com", purpose: "testing"
    )
    assert_equal "a-uuid",     result[:agent_id]
    assert_equal "jwt.tok.en", result[:session_jwt]
    assert_equal "active",     result[:status]
  end

  it "sends default framework in registration payload" do
    stub_request(:post, "#{BASE}/api/v1/agents")
      .with(body: hash_including("framework" => "agentum-ruby-sdk"))
      .to_return(json_response({ agent_id: "a1", session_jwt: "tok", status: "active",
                                 public_key_pem: "" }))
    @client.register_agent(name: "bot", owner_email: "o@t.com", purpose: "test")
    assert_requested(:post, "#{BASE}/api/v1/agents")
  end

  # ── List agents ──────────────────────────────────────────────────────────────

  it "returns array from list_agents (array response)" do
    stub_request(:get, /\/api\/v1\/agents/)
      .to_return(json_response([{ agent_id: "a1" }, { agent_id: "a2" }]))
    agents = @client.list_agents
    assert_equal 2, agents.length
    assert_equal "a1", agents.first[:agent_id]
  end

  it "unwraps {agents:[]} from list_agents" do
    stub_request(:get, /\/api\/v1\/agents/)
      .to_return(json_response({ agents: [{ agent_id: "a1" }] }))
    agents = @client.list_agents
    assert_equal 1, agents.length
  end

  it "update_agent PUTs to the agent endpoint with attrs" do
    stub_request(:put, "#{BASE}/api/v1/agents/a1")
      .with(body: { name: "updated-bot", purpose: "new-purpose" }.to_json)
      .to_return(json_response({ agent_id: "a1", name: "updated-bot", purpose: "new-purpose" }))

    result = @client.update_agent("a1", name: "updated-bot", purpose: "new-purpose")

    assert_equal "a1", result[:agent_id]
    assert_equal "updated-bot", result[:name]
    assert_requested(:put, "#{BASE}/api/v1/agents/a1")
  end

  # ── Policy ───────────────────────────────────────────────────────────────────

  it "simulate_policy returns outcome hash" do
    stub_request(:post, "#{BASE}/api/v1/policies/simulate")
      .to_return(json_response({ outcome: "Allow", rule_id: nil, reason: nil }))
    result = @client.simulate_policy("a1", "http.get", "https://api.example.com")
    assert_equal "Allow", result[:outcome]
  end

  it "allowed? returns true when Allow" do
    stub_request(:post, "#{BASE}/api/v1/policies/simulate")
      .to_return(json_response({ outcome: "Allow" }))
    assert @client.allowed?("a1", "http.get", "https://api.example.com")
  end

  it "allowed? returns false when Deny" do
    stub_request(:post, "#{BASE}/api/v1/policies/simulate")
      .to_return(json_response({ outcome: "Deny" }))
    refute @client.allowed?("a1", "http.delete", "https://api.example.com")
  end

  # ── Sessions ─────────────────────────────────────────────────────────────────

  it "start_session returns session info" do
    stub_request(:post, "#{BASE}/api/v1/sessions")
      .to_return(json_response({ session_id: "s-1", agent_id: "a1",
                                 jwt: "tok", started_at: "2024-01-01T00:00:00Z" }))
    sess = @client.start_session("a1")
    assert_equal "s-1", sess[:session_id]
  end

  it "end_session returns nil" do
    stub_request(:post, "#{BASE}/api/v1/sessions/s-1/end")
      .to_return(json_response({}))
    assert_nil @client.end_session("s-1")
  end

  # ── Credentials ──────────────────────────────────────────────────────────────

  it "issue_credential returns lease" do
    stub_request(:post, "#{BASE}/api/v1/vault/issue")
      .to_return(json_response({
        lease_id: "l-1", agent_id: "a1", service_name: "stripe",
        value: "sk_test_secret", expires_at: "2024-01-01T01:00:00Z"
      }))
    lease = @client.issue_credential("a1", "stripe")
    assert_equal "l-1",           lease[:lease_id]
    assert_equal "sk_test_secret", lease[:value]
  end

  it "revoke_credential sends DELETE to /vault/leases/:id" do
    stub_request(:delete, "#{BASE}/api/v1/vault/leases/l-1")
      .to_return(status: 204, body: "")
    assert_nil @client.revoke_credential("l-1")
    assert_requested(:delete, "#{BASE}/api/v1/vault/leases/l-1")
  end

  # ── Alerts ───────────────────────────────────────────────────────────────────

  it "list_alerts returns array" do
    stub_request(:get, "#{BASE}/api/v1/alerts")
      .to_return(json_response([{
        alert_id: "al-1", alert_type: "policy_violation",
        severity: "high", title: "Test", acked: false
      }]))
    alerts = @client.list_alerts
    assert_equal 1, alerts.length
    assert_equal "al-1",  alerts.first[:alert_id]
    assert_equal "high",  alerts.first[:severity]
    assert_equal false,   alerts.first[:acked]
  end

  # ── Error handling ────────────────────────────────────────────────────────────

  it "raises NotFoundError on 404" do
    stub_request(:get, "#{BASE}/api/v1/agents/missing")
      .to_return(json_response({ error: "not found" }, status: 404))
    assert_raises(Agentum::NotFoundError) { @client.get_agent("missing") }
  end

  it "NotFoundError#not_found? is true" do
    stub_request(:get, "#{BASE}/api/v1/agents/missing")
      .to_return(json_response({ error: "not found" }, status: 404))
    err = assert_raises(Agentum::NotFoundError) { @client.get_agent("missing") }
    assert err.not_found?
    assert_equal 404, err.status_code
  end

  it "raises UnauthorizedError on 401" do
    stub_request(:get, /\/api\/v1\/agents/)
      .to_return(json_response({ error: "Unauthorized" }, status: 401))
    assert_raises(Agentum::UnauthorizedError) { @client.list_agents }
  end

  it "raises ForbiddenError on 403" do
    stub_request(:get, /\/api\/v1\/agents/)
      .to_return(json_response({ error: "Forbidden" }, status: 403))
    assert_raises(Agentum::ForbiddenError) { @client.list_agents }
  end

  it "raises ConflictError on 409" do
    stub_request(:post, "#{BASE}/api/v1/agents")
      .to_return(json_response({ error: "name already exists" }, status: 409))
    err = assert_raises(Agentum::ConflictError) do
      @client.register_agent(name: "dup", owner_email: "o@t.com", purpose: "t")
    end
    assert err.conflict?
  end

  it "raises NetworkError on connection refused" do
    stub_request(:get, /\/api\/v1\/agents/).to_raise(Errno::ECONNREFUSED)
    assert_raises(Agentum::NetworkError) { @client.list_agents }
  end

  # ── Auth header ───────────────────────────────────────────────────────────────

  it "sends Bearer token when set" do
    @client.token = "my-jwt"
    stub_request(:get, /\/api\/v1\/agents/)
      .with(headers: { "Authorization" => "Bearer my-jwt" })
      .to_return(json_response([]))
    @client.list_agents
    assert_requested(:get, /\/api\/v1\/agents/,
                     headers: { "Authorization" => "Bearer my-jwt" })
  end

  it "does not send Authorization header when no token" do
    stub_request(:get, /\/api\/v1\/agents/)
      .to_return(json_response([]))
    @client.list_agents
    assert_not_requested(:get, /\/api\/v1\/agents/,
                         headers: { "Authorization" => /.*/ })
  end

  # ── Shadow Agents ─────────────────────────────────────────────────────────────

  it "list_shadow_agents uses /shadow path" do
    stub_request(:get, "#{BASE}/api/v1/shadow")
      .to_return(json_response([{ shadow_id: "sh1" }]))
    shadows = @client.list_shadow_agents
    assert_equal 1, shadows.length
    assert_equal "sh1", shadows.first[:shadow_id]
  end

  it "promote_shadow_agent POSTs to /shadow/:id/promote" do
    stub_request(:post, "#{BASE}/api/v1/shadow/sh1/promote")
      .to_return(json_response({ agent_id: "a1", status: "active" }))
    result = @client.promote_shadow_agent("sh1")
    assert_equal "a1", result[:agent_id]
    assert_requested(:post, "#{BASE}/api/v1/shadow/sh1/promote")
  end

  # ── Sessions list ─────────────────────────────────────────────────────────────

  it "list_sessions returns array" do
    stub_request(:get, "#{BASE}/api/v1/sessions")
      .to_return(json_response([{ session_id: "s1" }, { session_id: "s2" }]))
    sessions = @client.list_sessions
    assert_equal 2, sessions.length
  end

  # ── HITL ─────────────────────────────────────────────────────────────────────

  it "list_hitl_requests GETs /hitl/requests" do
    stub_request(:get, "#{BASE}/api/v1/hitl/requests")
      .to_return(json_response([{ request_id: "r1", status: "pending" }]))
    reqs = @client.list_hitl_requests
    assert_equal 1, reqs.length
    assert_equal "r1", reqs.first[:request_id]
  end

  it "get_hitl_request GETs /hitl/requests/:id" do
    stub_request(:get, "#{BASE}/api/v1/hitl/requests/r1")
      .to_return(json_response({ request_id: "r1", status: "pending" }))
    req = @client.get_hitl_request("r1")
    assert_equal "r1", req[:request_id]
  end

  it "decide_hitl_request POSTs to /hitl/requests/:id/decide" do
    stub_request(:post, "#{BASE}/api/v1/hitl/requests/r1/decide")
      .with(body: hash_including("decision" => "approve"))
      .to_return(json_response({ request_id: "r1", status: "approved" }))
    result = @client.decide_hitl_request("r1", "approve")
    assert_equal "approved", result[:status]
  end

  it "decide_hitl_request includes reason when provided" do
    stub_request(:post, "#{BASE}/api/v1/hitl/requests/r1/decide")
      .with(body: hash_including("decision" => "deny", "reason" => "too risky"))
      .to_return(json_response({ request_id: "r1", status: "denied" }))
    result = @client.decide_hitl_request("r1", "deny", reason: "too risky")
    assert_equal "denied", result[:status]
  end

  # ── Delegation ────────────────────────────────────────────────────────────────

  it "issue_delegation POSTs to /agents/:id/delegate" do
    stub_request(:post, "#{BASE}/api/v1/agents/a1/delegate")
      .with(body: hash_including("delegate_id" => "a2", "scope" => "read"))
      .to_return(json_response({ delegation_token: "tok", expires_at: "2099-01-01T00:00:00Z" }))
    result = @client.issue_delegation(agent_id: "a1", delegate_id: "a2", scope: "read")
    assert_equal "tok", result[:delegation_token]
  end

  it "verify_delegation GETs /agents/:id/delegate/verify with token param" do
    stub_request(:get, "#{BASE}/api/v1/agents/a1/delegate/verify")
      .with(query: { token: "jwt123" })
      .to_return(json_response({ valid: true }))
    result = @client.verify_delegation("a1", "jwt123")
    assert_equal true, result[:valid]
  end

  # ── ingest_audit_event never raises ──────────────────────────────────────────

  it "ingest_audit_event swallows errors silently" do
    stub_request(:post, "#{BASE}/api/v1/audit/ingest").to_return(status: 500, body: "error")
    assert_nil @client.ingest_audit_event(
      agent_id: "a1", session_id: "s1", event_type: "llm_start"
    )
  end

  # ── Alerts ─────────────────────────────────────────────────────────────────────

  it "ack_alert omits acked_by from body when not provided" do
    stub_request(:post, "#{BASE}/api/v1/alerts/al-1/ack")
      .with { |req| !req.body.include?("acked_by") }
      .to_return(json_response({ alert_id: "al-1", acked: true }))
    result = @client.ack_alert("al-1")
    assert_equal true, result[:acked]
  end

  it "ack_alert sends acked_by when provided" do
    stub_request(:post, "#{BASE}/api/v1/alerts/al-1/ack")
      .with(body: hash_including("acked_by" => "admin@example.com"))
      .to_return(json_response({ alert_id: "al-1", acked: true }))
    result = @client.ack_alert("al-1", acked_by: "admin@example.com")
    assert_equal true, result[:acked]
  end

  # ── X-API-Key header ──────────────────────────────────────────────────────────

  it "sends X-API-Key header when api_key is configured" do
    stub_request(:get, "#{BASE}/api/v1/agents")
      .with(headers: { "X-API-Key" => "sk-test-key" })
      .to_return(json_response([]))
    c = Agentum::Client.new(BASE, api_key: "sk-test-key")
    c.list_agents
    assert_requested :get, "#{BASE}/api/v1/agents", headers: { "X-API-Key" => "sk-test-key" }
  end

  it "sends both X-API-Key and Authorization when both configured" do
    stub_request(:get, "#{BASE}/api/v1/agents")
      .with(headers: { "X-API-Key" => "sk-mgmt", "Authorization" => "Bearer bearer-jwt" })
      .to_return(json_response([]))
    c = Agentum::Client.new(BASE, api_key: "sk-mgmt", token: "bearer-jwt")
    c.list_agents
    assert_requested :get, "#{BASE}/api/v1/agents",
      headers: { "X-API-Key" => "sk-mgmt", "Authorization" => "Bearer bearer-jwt" }
  end
end
