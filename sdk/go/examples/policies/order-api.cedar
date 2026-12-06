// Demo policy for the Go-framework examples (gin/chi/echo webapps).
//
// Mirrors examples/webapp-agent/policies/* in shape:
//   1. Path-gated permit on http.get for the orders API.
//   2. Session-user gating: only alice@corp is allowed; bob@corp denies.
//   3. Explicit forbid on http.delete to demonstrate a negative path even
//      when a future permit accidentally widens http.*.
//
// Replace __AGENT_ID__ with the UUID returned by `agentum admin agents register`.

permit(
  principal == Agentum::Agent::"__AGENT_ID__",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"api.example.com"
) when {
  context has user &&
  context.user.email == "alice@corp" &&
  context.path like "/api/orders*"
};

forbid(
  principal == Agentum::Agent::"__AGENT_ID__",
  action    == Agentum::Action::"http.delete",
  resource  == Agentum::Resource::"api.example.com"
);
