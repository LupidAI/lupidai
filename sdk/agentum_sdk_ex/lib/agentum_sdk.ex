defmodule AgentumSdk do
  @moduledoc """
  Agentum SDK for Elixir — delegates to AgentumSdk.Client.
  """
  defdelegate new(base_url, opts \\ []), to: AgentumSdk.Client
  defdelegate set_token(client, token), to: AgentumSdk.Client
  defdelegate health(client),           to: AgentumSdk.Client
end
