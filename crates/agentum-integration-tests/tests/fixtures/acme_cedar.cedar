// S1-15 — example copilot access policy.
//
// permit baseline so the happy-path test sees Allow; forbid clause
// fires only when both `environment` resolves to `prod` AND
// `user_class` resolves to `anonymous`. The E2E test's mock classifier
// returns `paying`, so the forbid clause does NOT match → Allow.

permit (principal, action, resource);

forbid (principal, action, resource) when {
  context.environment == "prod" && context.user_class == "anonymous"
};
