defmodule AgentumSdk.Client do
  @moduledoc """
  HTTP client for the Agentum REST API.

  Uses `Req` for HTTP transport and `Jason` for JSON.

  ## Example

      {:ok, client} = AgentumSdk.Client.new("http://localhost:8080")
      {:ok, agent}  = AgentumSdk.Client.register_agent(client, %{
        name:        "my-bot",
        owner_email: "owner@example.com",
        purpose:     "data processing"
      })
      client = AgentumSdk.Client.set_token(client, agent["session_jwt"])

      {:ok, true} = AgentumSdk.Client.is_allowed(client, agent["agent_id"], "http.get", "https://api.example.com")
  """

  @sdk_version "0.1.0"

  defstruct base_url: nil, token: nil, api_key: nil, req: nil

  @type t :: %__MODULE__{
    base_url: String.t(),
    token:    String.t() | nil,
    api_key:  String.t() | nil,
    req:      Req.Request.t()
  }

  # ── Constructor ──────────────────────────────────────────────────────────────

  @doc "Create a new client. Optionally provide a `Req.Request` for test injection."
  @spec new(String.t(), keyword()) :: {:ok, t()}
  def new(base_url, opts \\ []) do
    req = Keyword.get(opts, :req, Req.new(retry: false))
    {:ok, %__MODULE__{
      base_url: String.trim_trailing(base_url, "/"),
      token:    Keyword.get(opts, :token),
      api_key:  Keyword.get(opts, :api_key),
      req:      req
    }}
  end

  # ── Auth ─────────────────────────────────────────────────────────────────────

  @doc "Set the Bearer JWT. Returns updated client struct."
  @spec set_token(t(), String.t()) :: t()
  def set_token(client, token), do: %{client | token: token}

  @doc "Remove the Bearer JWT. Returns updated client struct."
  @spec clear_token(t()) :: t()
  def clear_token(client), do: %{client | token: nil}

  @doc "Set the API key for management API auth (X-API-Key header). Returns updated client."
  @spec set_api_key(t(), String.t()) :: t()
  def set_api_key(client, key), do: %{client | api_key: key}

  @doc "Remove the API key. Returns updated client."
  @spec clear_api_key(t()) :: t()
  def clear_api_key(client), do: %{client | api_key: nil}

  # ── Internal helpers ─────────────────────────────────────────────────────────

  defp api_url(client, path) do
    path = String.trim_leading(path, "/")
    "#{client.base_url}/api/v1/#{path}"
  end

  defp base_headers(client) do
    headers = [
      {"accept",     "application/json"},
      {"user-agent", "agentum-elixir-sdk/#{@sdk_version}"}
    ]
    headers = case client.token do
      nil   -> headers
      token -> [{"authorization", "Bearer #{token}"} | headers]
    end
    case client.api_key do
      nil -> headers
      key -> [{"x-api-key", key} | headers]
    end
  end

  defp handle_response(%{status: status, body: body}) when status in 200..299 do
    {:ok, body}
  end
  defp handle_response(%{status: status, body: body}) do
    msg = case body do
      %{"error" => e} -> e
      _               -> "HTTP #{status}"
    end
    {:error, {status_to_error(status), msg, body}}
  end

  defp status_to_error(401), do: :unauthorized
  defp status_to_error(403), do: :forbidden
  defp status_to_error(404), do: :not_found
  defp status_to_error(409), do: :conflict
  defp status_to_error(code), do: {:http_error, code}

  defp get(client, path, query \\ %{}) do
    params = Enum.filter(query, fn {_, v} -> v != nil end) |> Map.new()
    Req.get(client.req,
      url:     api_url(client, path),
      params:  params,
      headers: base_headers(client),
      decode_body: false
    )
    |> case do
      {:ok, resp}  -> handle_response(%{status: resp.status, body: Jason.decode!(resp.body, keys: :strings)})
      {:error, e}  -> {:error, {:network_error, inspect(e)}}
    end
  end

  defp post(client, path, body \\ %{}) do
    Req.post(client.req,
      url:     api_url(client, path),
      json:    body,
      headers: base_headers(client),
      decode_body: false
    )
    |> case do
      {:ok, resp} ->
        decoded = if resp.body == "" or resp.body == nil, do: %{}, else: Jason.decode!(resp.body, keys: :strings)
        handle_response(%{status: resp.status, body: decoded})
      {:error, e} -> {:error, {:network_error, inspect(e)}}
    end
  end

  defp put(client, path, body) do
    Req.put(client.req,
      url:     api_url(client, path),
      json:    body,
      headers: base_headers(client),
      decode_body: false
    )
    |> case do
      {:ok, resp}  -> handle_response(%{status: resp.status, body: Jason.decode!(resp.body, keys: :strings)})
      {:error, e}  -> {:error, {:network_error, inspect(e)}}
    end
  end

  defp delete(client, path) do
    Req.delete(client.req,
      url:     api_url(client, path),
      headers: base_headers(client),
      decode_body: false
    )
    |> case do
      {:ok, resp} ->
        decoded = if resp.body == "" or resp.body == nil, do: %{}, else: Jason.decode!(resp.body, keys: :strings)
        handle_response(%{status: resp.status, body: decoded})
      {:error, e} -> {:error, {:network_error, inspect(e)}}
    end
  end

  # ── Health ───────────────────────────────────────────────────────────────────

  @doc "Check that the Agentum API is reachable and healthy."
  def health(client) do
    Req.get(client.req,
      url:     "#{client.base_url}/health",
      headers: base_headers(client),
      decode_body: false
    )
    |> case do
      {:ok, resp}  -> handle_response(%{status: resp.status, body: Jason.decode!(resp.body, keys: :strings)})
      {:error, e}  -> {:error, {:network_error, inspect(e)}}
    end
  end

  # ── Agents ───────────────────────────────────────────────────────────────────

  @doc "Register a new agent. Returns map with agent_id, session_jwt, etc."
  def register_agent(client, attrs) do
    body = Map.merge(%{
      framework:      "agentum-elixir-sdk",
      declared_tools: [],
      data_classes:   []
    }, attrs)
    post(client, "agents", body)
  end

  @doc "Fetch a single agent by ID."
  def get_agent(client, agent_id), do: get(client, "agents/#{agent_id}")

  @doc "List agents with optional filters."
  def list_agents(client, opts \\ %{}) do
    with {:ok, raw} <- get(client, "agents", opts) do
      agents = case raw do
        list when is_list(list)                          -> list
        %{"agents" => list} when is_list(list)           -> list
        _                                                -> []
      end
      {:ok, agents}
    end
  end

  @doc "Update mutable fields of an agent."
  def update_agent(client, agent_id, fields), do: put(client, "agents/#{agent_id}", fields)

  @doc "Trigger the kill-switch."
  def kill_agent(client, agent_id), do: post(client, "agents/#{agent_id}/kill")

  # ── Sessions ─────────────────────────────────────────────────────────────────

  @doc "Start a new session."
  def start_session(client, agent_id), do: post(client, "sessions", %{agent_id: agent_id})

  @doc "End an active session."
  def end_session(client, session_id), do: post(client, "sessions/#{session_id}/end")

  @doc "Fetch session details."
  def get_session(client, session_id), do: get(client, "sessions/#{session_id}")

  # ── Policy ───────────────────────────────────────────────────────────────────

  @doc "Simulate a Cedar policy decision."
  def simulate_policy(client, agent_id, action, resource) do
    post(client, "policies/simulate", %{agent_id: agent_id, action: action, resource: resource})
  end

  @doc "Return true if Cedar policy allows the action on the resource."
  def is_allowed(client, agent_id, action, resource) do
    with {:ok, %{"outcome" => outcome}} <- simulate_policy(client, agent_id, action, resource) do
      {:ok, outcome == "Allow"}
    end
  end

  # ── Audit ────────────────────────────────────────────────────────────────────

  @doc "Fetch recent audit events."
  def list_audit(client, opts \\ %{}) do
    with {:ok, raw} <- get(client, "audit", opts) do
      events = case raw do
        list when is_list(list)                       -> list
        %{"events" => list} when is_list(list)         -> list
        _                                             -> []
      end
      {:ok, events}
    end
  end

  @doc "Ingest a custom audit event. Best-effort — never fails."
  def ingest_audit_event(client, agent_id, session_id, event_type, outcome \\ "ok") do
    # post/3 returns {:ok, _} | {:error, _} tuples and never raises, so the
    # result is intentionally discarded — errors are silently ignored.
    _ = post(client, "audit/ingest", %{
      agent_id:   agent_id,
      session_id: session_id,
      event_type: event_type,
      outcome:    outcome
    })
    :ok
  end

  # ── Alerts ───────────────────────────────────────────────────────────────────

  @doc "List security alerts."
  def list_alerts(client, opts \\ %{}) do
    with {:ok, raw} <- get(client, "alerts", opts) do
      alerts = case raw do
        list when is_list(list)                       -> list
        %{"alerts" => list} when is_list(list)         -> list
        _                                             -> []
      end
      {:ok, alerts}
    end
  end

  @doc "Acknowledge an alert."
  def ack_alert(client, alert_id, acked_by \\ nil) do
    body = if acked_by, do: %{acked_by: acked_by}, else: %{}
    post(client, "alerts/#{alert_id}/ack", body)
  end

  # ── Vault / Credentials ──────────────────────────────────────────────────────

  @doc "Issue a short-lived vault credential."
  def issue_credential(client, agent_id, service_name) do
    post(client, "vault/issue", %{agent_id: agent_id, service_name: service_name})
  end

  @doc "Revoke a vault credential lease."
  def revoke_credential(client, lease_id), do: delete(client, "vault/leases/#{lease_id}")

  # ── Shadow Agents ────────────────────────────────────────────────────────────

  @doc "List shadow (unregistered) agents."
  def list_shadow_agents(client) do
    with {:ok, raw} <- get(client, "shadow") do
      agents = case raw do
        list when is_list(list)                             -> list
        %{"shadow_agents" => list} when is_list(list)       -> list
        _                                                   -> []
      end
      {:ok, agents}
    end
  end

  @doc "Promote a shadow agent to a registered agent."
  def promote_shadow_agent(client, shadow_id), do: post(client, "shadow/#{shadow_id}/promote")

  # ── MCP Servers ──────────────────────────────────────────────────────────────

  @doc "List registered MCP servers."
  def list_mcp_servers(client) do
    with {:ok, raw} <- get(client, "mcp/servers") do
      servers = case raw do
        list when is_list(list)                       -> list
        %{"servers" => list} when is_list(list)        -> list
        _                                             -> []
      end
      {:ok, servers}
    end
  end

  @doc "Get a single MCP server by ID."
  def get_mcp_server(client, server_id), do: get(client, "mcp/servers/#{server_id}")

  # ── Sessions (list) ───────────────────────────────────────────────────────────

  @doc "List all sessions."
  def list_sessions(client) do
    with {:ok, raw} <- get(client, "sessions") do
      sessions = case raw do
        list when is_list(list)                          -> list
        %{"sessions" => list} when is_list(list)         -> list
        _                                                -> []
      end
      {:ok, sessions}
    end
  end

  # ── HITL ─────────────────────────────────────────────────────────────────────

  @doc "List pending HITL requests."
  def list_hitl_requests(client) do
    with {:ok, raw} <- get(client, "hitl/requests") do
      requests = case raw do
        list when is_list(list)                           -> list
        %{"requests" => list} when is_list(list)          -> list
        _                                                 -> []
      end
      {:ok, requests}
    end
  end

  @doc "Get a single HITL request by ID."
  def get_hitl_request(client, request_id), do: get(client, "hitl/requests/#{request_id}")

  @doc "Decide (approve or deny) a HITL request."
  def decide_hitl_request(client, request_id, decision, reason \\ nil) do
    body = %{decision: decision}
    body = if reason, do: Map.put(body, :reason, reason), else: body
    post(client, "hitl/requests/#{request_id}/decide", body)
  end

  # ── Delegation ────────────────────────────────────────────────────────────────

  @doc "Issue a delegation token."
  def issue_delegation(client, agent_id, delegate_id, scope) do
    post(client, "agents/#{agent_id}/delegate", %{
      delegate_id: delegate_id,
      scope:       scope
    })
  end

  @doc "Verify a delegation token for an agent."
  def verify_delegation(client, agent_id, token) do
    get(client, "agents/#{agent_id}/delegate/verify", %{token: token})
  end
end
