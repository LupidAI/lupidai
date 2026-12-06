---
name: Bug Report
about: Report something that is broken or behaving unexpectedly
title: "fix: "
labels: ["bug", "needs-triage"]
assignees: []
---

## Summary

<!-- A clear, one-sentence description of the bug -->

## Component

<!-- Which part of Agentum is affected? -->
- [ ] HTTPS Gateway (`:7070`)
- [ ] REST API (`:7071`)
- [ ] MCP Gateway (`:7072`)
- [ ] Local PDP Sidecar
- [ ] Frontend Dashboard
- [ ] Vault / Credentials
- [ ] Authentication / JWT
- [ ] Cedar Authorization
- [ ] Audit Logging
- [ ] Kill Switch
- [ ] HITL Approval
- [ ] SDK (Rust / Python / TypeScript)
- [ ] Docker / Deployment
- [ ] Other: ___

## Steps to Reproduce

<!-- Provide a minimal, reliable reproduction. The more specific, the faster we can fix it. -->

1.
2.
3.

## Expected Behavior

<!-- What should happen -->

## Actual Behavior

<!-- What actually happens -->

## Logs / Error Output

<!-- Paste relevant logs. Set RUST_LOG=debug for more detail. -->

```
paste logs here
```

## Environment

| Field | Value |
|---|---|
| Agentum version / commit | |
| OS | |
| Rust version (`rustc --version`) | |
| Node version (`node --version`) | |
| Docker version | |
| Deployment method | Docker Compose / bare metal / Kubernetes |
| Database | PostgreSQL version |
| Optional DBs | Redis / ClickHouse / ScyllaDB — yes/no |

## Additional Context

<!-- Any other relevant information: Cedar policy snippets, agent config, network setup, etc. -->
