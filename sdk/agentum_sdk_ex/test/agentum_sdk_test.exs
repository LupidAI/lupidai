defmodule AgentumSdkTest do
  use ExUnit.Case, async: true

  alias AgentumSdk.Client

  defp start_bypass(), do: Bypass.open()

  defp stub(bypass, method, path, status, body) do
    Bypass.expect_once(bypass, method, path, fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(status, Jason.encode!(body))
    end)
  end

  defp stub_any(bypass, status, body) do
    Bypass.stub(bypass, :any, :any, fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(status, Jason.encode!(body))
    end)
  end

  defp make_client(bypass, token \\ "test-token") do
    {:ok, client} = Client.new("http://localhost:#{bypass.port}")
    if token != "", do: Client.set_token(client, token), else: client
  end

  @agent %{
    "agent_id" => "ag1", "name" => "test-bot", "status" => "active",
    "owner_email" => "e@e.com", "purpose" => "p", "framework" => "f",
    "declared_tools" => [], "data_classes" => [], "trust_level" => "medium",
    "version" => 1, "created_at" => "2024-01-01", "updated_at" => "2024-01-01"
  }
  @session %{
    "session_id" => "s1", "agent_id" => "ag1", "jwt" => "tok",
    "started_at" => "2024-01-01", "status" => "active"
  }

  test "health returns status" do
    bypass = start_bypass()
    Bypass.expect_once(bypass, "GET", "/health", fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(200, ~s({"status":"ok","version":"0.5.0"}))
    end)
    assert {:ok, %{"status" => "ok", "version" => "0.5.0"}} = Client.health(make_client(bypass))
  end

  test "set_token attaches Authorization header" do
    bypass = start_bypass()
    Bypass.expect_once(bypass, "GET", "/api/v1/agents/ag1", fn conn ->
      assert Plug.Conn.get_req_header(conn, "authorization") == ["Bearer my-jwt"]
      conn |> Plug.Conn.put_resp_content_type("application/json") |> Plug.Conn.send_resp(200, Jason.encode!(@agent))
    end)
    client = make_client(bypass, "") |> Client.set_token("my-jwt")
    assert {:ok, _} = Client.get_agent(client, "ag1")
  end

  test "clear_token removes header" do
    bypass = start_bypass()
    Bypass.expect_once(bypass, "GET", "/api/v1/agents/ag1", fn conn ->
      assert Plug.Conn.get_req_header(conn, "authorization") == []
      conn |> Plug.Conn.put_resp_content_type("application/json") |> Plug.Conn.send_resp(200, Jason.encode!(@agent))
    end)
    client = make_client(bypass) |> Client.clear_token()
    assert {:ok, _} = Client.get_agent(client, "ag1")
  end

  test "register_agent returns response" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/agents", 201, Map.merge(@agent, %{"session_jwt" => "jwt1"}))
    assert {:ok, %{"agent_id" => "ag1", "session_jwt" => "jwt1"}} =
      Client.register_agent(make_client(bypass), %{name: "bot", owner_email: "e@e.com", purpose: "p"})
  end

  test "get_agent returns agent data" do
    bypass = start_bypass()
    stub(bypass, "GET", "/api/v1/agents/ag1", 200, @agent)
    assert {:ok, %{"agent_id" => "ag1", "name" => "test-bot"}} = Client.get_agent(make_client(bypass), "ag1")
  end

  test "list_agents handles array shape" do
    bypass = start_bypass()
    stub_any(bypass, 200, [@agent, Map.put(@agent, "agent_id", "a2")])
    assert {:ok, [%{"agent_id" => "ag1"}, %{"agent_id" => "a2"}]} = Client.list_agents(make_client(bypass))
  end

  test "list_agents handles object shape" do
    bypass = start_bypass()
    stub_any(bypass, 200, %{"agents" => [@agent]})
    assert {:ok, [%{"agent_id" => "ag1"}]} = Client.list_agents(make_client(bypass))
  end

  test "kill_agent posts to kill endpoint" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/agents/ag1/kill", 200, @agent)
    assert {:ok, _} = Client.kill_agent(make_client(bypass), "ag1")
  end

  test "start_session returns session" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/sessions", 201, @session)
    assert {:ok, %{"session_id" => "s1"}} = Client.start_session(make_client(bypass), "ag1")
  end

  test "end_session posts to end endpoint" do
    bypass = start_bypass()
    Bypass.expect_once(bypass, "POST", "/api/v1/sessions/s1/end", fn conn -> Plug.Conn.send_resp(conn, 204, "") end)
    assert {:ok, _} = Client.end_session(make_client(bypass), "s1")
  end

  test "get_session returns session" do
    bypass = start_bypass()
    stub(bypass, "GET", "/api/v1/sessions/s1", 200, @session)
    assert {:ok, %{"session_id" => "s1"}} = Client.get_session(make_client(bypass), "s1")
  end

  test "simulate_policy returns outcome" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/policies/simulate", 200, %{"outcome" => "Allow", "rule_id" => "r1"})
    assert {:ok, %{"outcome" => "Allow"}} = Client.simulate_policy(make_client(bypass), "ag1", "http.get", "https://example.com")
  end

  test "is_allowed returns true on Allow" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/policies/simulate", 200, %{"outcome" => "Allow"})
    assert {:ok, true} = Client.is_allowed(make_client(bypass), "ag1", "http.get", "https://example.com")
  end

  test "is_allowed returns false on Deny" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/policies/simulate", 200, %{"outcome" => "Deny"})
    assert {:ok, false} = Client.is_allowed(make_client(bypass), "ag1", "http.delete", "https://example.com")
  end

  test "list_audit returns events" do
    bypass = start_bypass()
    stub_any(bypass, 200, [%{"event_id" => "e1", "event_type" => "http.get", "ts" => "2024-01-01", "risk_score" => 0.1}])
    assert {:ok, [%{"event_id" => "e1"}]} = Client.list_audit(make_client(bypass))
  end

  test "ingest_audit_event never fails" do
    bypass = start_bypass()
    stub_any(bypass, 500, %{"error" => "boom"})
    assert :ok = Client.ingest_audit_event(make_client(bypass), "ag1", "s1", "custom.event")
  end

  test "list_alerts returns alerts" do
    bypass = start_bypass()
    stub_any(bypass, 200, [%{"alert_id" => "al1", "severity" => "high", "title" => "Anomaly", "acked" => false, "alert_type" => "anomaly", "ts" => "2024-01-01"}])
    assert {:ok, [%{"alert_id" => "al1"}]} = Client.list_alerts(make_client(bypass))
  end

  test "ack_alert posts to ack endpoint" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/alerts/al1/ack", 200, %{"alert_id" => "al1", "acked" => true, "severity" => "high", "title" => "Anomaly", "alert_type" => "anomaly", "ts" => "2024-01-01"})
    assert {:ok, %{"acked" => true}} = Client.ack_alert(make_client(bypass), "al1", "ops@example.com")
  end

  test "issue_credential returns lease" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/vault/issue", 201, %{"lease_id" => "l1", "value" => "sk_test_123", "agent_id" => "ag1", "service_name" => "stripe", "expires_at" => "2024-01-01"})
    assert {:ok, %{"lease_id" => "l1", "value" => "sk_test_123"}} = Client.issue_credential(make_client(bypass), "ag1", "stripe")
  end

  test "revoke_credential sends DELETE to /vault/leases/:id" do
    bypass = start_bypass()
    Bypass.expect_once(bypass, "DELETE", "/api/v1/vault/leases/l1", fn conn -> Plug.Conn.send_resp(conn, 204, "") end)
    assert {:ok, _} = Client.revoke_credential(make_client(bypass), "l1")
  end

  test "list_shadow_agents uses /shadow path" do
    bypass = start_bypass()
    stub(bypass, "GET", "/api/v1/shadow", 200, [%{"shadow_id" => "sh1", "detected_framework" => "langchain", "first_seen" => "2024-01-01", "last_seen" => "2024-01-01", "request_count" => 5, "promoted" => false}])
    assert {:ok, [%{"shadow_id" => "sh1"}]} = Client.list_shadow_agents(make_client(bypass))
  end

  test "promote_shadow_agent posts to /shadow/:id/promote" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/shadow/sh1/promote", 200, %{"agent_id" => "ag1", "status" => "active"})
    assert {:ok, %{"agent_id" => "ag1"}} = Client.promote_shadow_agent(make_client(bypass), "sh1")
  end

  test "list_sessions returns sessions" do
    bypass = start_bypass()
    stub_any(bypass, 200, [%{"session_id" => "s1"}])
    assert {:ok, [%{"session_id" => "s1"}]} = Client.list_sessions(make_client(bypass))
  end

  test "list_hitl_requests returns list" do
    bypass = start_bypass()
    stub(bypass, "GET", "/api/v1/hitl/requests", 200, [%{"request_id" => "r1", "status" => "pending"}])
    assert {:ok, [%{"request_id" => "r1"}]} = Client.list_hitl_requests(make_client(bypass))
  end

  test "get_hitl_request returns request" do
    bypass = start_bypass()
    stub(bypass, "GET", "/api/v1/hitl/requests/r1", 200, %{"request_id" => "r1", "status" => "pending"})
    assert {:ok, %{"request_id" => "r1"}} = Client.get_hitl_request(make_client(bypass), "r1")
  end

  test "decide_hitl_request posts decision" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/hitl/requests/r1/decide", 200, %{"request_id" => "r1", "status" => "approved"})
    assert {:ok, %{"status" => "approved"}} = Client.decide_hitl_request(make_client(bypass), "r1", "approve")
  end

  test "issue_delegation posts to /agents/:id/delegate" do
    bypass = start_bypass()
    stub(bypass, "POST", "/api/v1/agents/a1/delegate", 200, %{"delegation_token" => "tok", "expires_at" => "2099-01-01"})
    assert {:ok, %{"delegation_token" => "tok"}} = Client.issue_delegation(make_client(bypass), "a1", "a2", "read")
  end

  test "verify_delegation gets /agents/:id/delegate/verify" do
    bypass = start_bypass()
    Bypass.expect_once(bypass, "GET", "/api/v1/agents/a1/delegate/verify", fn conn ->
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(200, ~s({"valid":true}))
    end)
    assert {:ok, %{"valid" => true}} = Client.verify_delegation(make_client(bypass), "a1", "jwt123")
  end

  test "update_agent uses PUT method" do
    bypass = start_bypass()
    stub(bypass, "PUT", "/api/v1/agents/ag1", 200, @agent)
    assert {:ok, %{"agent_id" => "ag1"}} = Client.update_agent(make_client(bypass), "ag1", %{name: "new-name"})
  end

  test "list_mcp_servers returns list" do
    bypass = start_bypass()
    stub_any(bypass, 200, [%{"server_id" => "sv1", "name" => "filesystem", "url" => "stdio://fs", "status" => "active"}])
    assert {:ok, [%{"server_id" => "sv1"}]} = Client.list_mcp_servers(make_client(bypass))
  end

  test "returns :unauthorized on 401" do
    bypass = start_bypass()
    stub_any(bypass, 401, %{"error" => "unauthorized"})
    assert {:error, {:unauthorized, "unauthorized", _}} = Client.get_agent(make_client(bypass), "ag1")
  end

  test "returns :forbidden on 403" do
    bypass = start_bypass()
    stub_any(bypass, 403, %{"error" => "forbidden"})
    assert {:error, {:forbidden, _, _}} = Client.get_agent(make_client(bypass), "ag1")
  end

  test "returns :not_found on 404" do
    bypass = start_bypass()
    stub_any(bypass, 404, %{"error" => "not found"})
    assert {:error, {:not_found, _, _}} = Client.get_agent(make_client(bypass), "missing")
  end

  test "returns :conflict on 409" do
    bypass = start_bypass()
    stub_any(bypass, 409, %{"error" => "conflict"})
    assert {:error, {:conflict, _, _}} = Client.register_agent(make_client(bypass), %{name: "dup", owner_email: "e@e.com", purpose: "p"})
  end

  test "returns http_error tuple on 500" do
    bypass = start_bypass()
    stub_any(bypass, 500, %{"error" => "boom"})
    assert {:error, {{:http_error, 500}, _, _}} = Client.get_agent(make_client(bypass), "ag1")
  end

  test "error message extracts error field" do
    bypass = start_bypass()
    stub_any(bypass, 404, %{"error" => "specific message"})
    assert {:error, {:not_found, "specific message", _}} = Client.get_agent(make_client(bypass), "ag1")
  end
end
