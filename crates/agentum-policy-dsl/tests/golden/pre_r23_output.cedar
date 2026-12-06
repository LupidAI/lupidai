forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.delete",
  resource  is Agentum::Resource
);

forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"pay.example.com"
)
when {
  context has request_data && context.request_data has "amount" && context.request_data["amount"] > 10000
};

forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"ship.example.com"
)
when {
  context has request_data && context.request_data has "region" && context.request_data["region"] != "domestic"
};

@advice("require_hitl")
forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"wire.example.com"
);

@advice("require_hitl:approvals=2,timeout=300")
forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.delete",
  resource  == Agentum::Resource::"api.example.com"
)
when {
  context.path like "/users/*"
};

forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"nuke_production"
);

@advice("require_hitl:timeout=120")
forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"transfer_funds"
)
when {
  context.mcp_server_name == "bank"
};

forbid(
  principal == Agentum::Agent::"agent-golden",
  action,
  resource  is Agentum::Resource
)
when {
  context has request_data && context.request_data has "risk" && context.request_data["risk"] > 90
};

@advice("require_hitl:approvals=3")
forbid(
  principal == Agentum::Agent::"agent-golden",
  action,
  resource  is Agentum::Resource
);

forbid(
  principal == Agentum::Agent::"agent-golden",
  action    in [Agentum::Action::"http.get", Agentum::Action::"http.post", Agentum::Action::"http.put", Agentum::Action::"http.delete", Agentum::Action::"http.patch"],
  resource  == Agentum::Resource::"billing.example.com"
)
when {
  context has user && context.user.attributes has "team_role" && context.user.attributes["team_role"] == "support"
};

forbid(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.delete",
  resource  == Agentum::Resource::"api.example.com"
)
when {
  context.path like "/tickets/*" &&
  context has user && context.user.attributes has "team_role" && context.user.attributes["team_role"] == "support"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"api.example.com"
);

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"api.example.com"
)
when {
  context.path like "/orders/*"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    in [Agentum::Action::"http.get", Agentum::Action::"http.post", Agentum::Action::"http.put", Agentum::Action::"http.delete", Agentum::Action::"http.patch"],
  resource  == Agentum::Resource::"files.example.com"
)
when {
  context.path like "/public/*" &&
  context has user && context.user.email like "*@example.com"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.put",
  resource  == Agentum::Resource::"api.example.com"
)
when {
  context has user && context.user.attributes has "role" && context.user.attributes["role"] == "admin"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.patch",
  resource  == Agentum::Resource::"api.example.com"
)
when {
  context has user && context.user.trust == "verified"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"claims.example.com"
)
when {
  context has request_data && context.request_data has "claim_type" && context.request_data["claim_type"] == "life"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.post",
  resource  == Agentum::Resource::"ledger.example.com"
)
when {
  context.path like "/adjust/*" &&
  context has user && context.user.trust == "trusted" &&
  context has request_data && context.request_data has "delta" && context.request_data["delta"] < -500
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"create_issue"
)
when {
  context.mcp_server_name == "jira"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  is Agentum::Resource
)
when {
  context.mcp_server_name == "github"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"send"
)
when {
  context has user && context.user.trust == "service"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action,
  resource  is Agentum::Resource
)
when {
  context has user && context.user.attributes has "role" && context.user.attributes["role"] == "root"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action,
  resource  is Agentum::Resource
)
when {
  context has user && context.user.attributes has "team_role" && context.user.attributes["team_role"] == "admin"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"http.get",
  resource  == Agentum::Resource::"api.example.com"
)
when {
  context.path like "/tickets/*" &&
  context has user && context.user.attributes has "team_role" && context.user.attributes["team_role"] == "support"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"create_issue"
)
when {
  context.mcp_server_name == "jira" &&
  context has user && context.user.attributes has "team_role" && context.user.attributes["team_role"] == "support"
};

permit(
  principal == Agentum::Agent::"agent-golden",
  action    == Agentum::Action::"mcp.tool.call",
  resource  == Agentum::Resource::"search"
)
when {
  context has user && context.user.attributes has "team_role" && context.user.attributes["team_role"] == "support"
};