// Realistic ~50-rule Cedar fixture for the PDP cache-miss bench.
//
// Shape (per L09 spec):
//   - ~25 permit + ~25 forbid rules
//   - ~10 carry @advice("require_hitl:approvals=N,timeout=S")
//   - ~15 carry when { principal.capabilities.contains("<cap>") } gates
//
// Syntactic template: src/engine.rs:1167,1265-1266,1710 and
// tests/integration.rs:889 (PERMIT_WITH_HITL).
//
// The bench loads this once via include_str! and authorizes against varying
// resource ids to force cache misses on every call.

// ─── Permits — capability-gated (15 rules) ────────────────────────────────────

permit(principal, action == Agentum::Action::"http.get", resource)
    when { principal.capabilities.contains("web_read") };

permit(principal, action == Agentum::Action::"http.post", resource)
    when { principal.capabilities.contains("web_post") };

permit(principal, action == Agentum::Action::"web.search", resource)
    when { principal.capabilities.contains("web_search") };

permit(principal, action == Agentum::Action::"file.read", resource)
    when { principal.capabilities.contains("file_read") };

permit(principal, action == Agentum::Action::"file.list", resource)
    when { principal.capabilities.contains("file_read") };

permit(principal, action == Agentum::Action::"db.query", resource)
    when { principal.capabilities.contains("db_read") };

permit(principal, action == Agentum::Action::"mcp.tool.list", resource)
    when { principal.capabilities.contains("mcp_read") };

permit(principal, action == Agentum::Action::"mcp.resource.read", resource)
    when { principal.capabilities.contains("mcp_read") };

permit(principal, action == Agentum::Action::"calendar.read", resource)
    when { principal.capabilities.contains("calendar_read") };

permit(principal, action == Agentum::Action::"email.read", resource)
    when { principal.capabilities.contains("email_read") };

permit(principal, action == Agentum::Action::"chat.read", resource)
    when { principal.capabilities.contains("chat_read") };

permit(principal, action == Agentum::Action::"ticket.read", resource)
    when { principal.capabilities.contains("ticket_read") };

permit(principal, action == Agentum::Action::"crm.read", resource)
    when { principal.capabilities.contains("crm_read") };

permit(principal, action == Agentum::Action::"analytics.query", resource)
    when { principal.capabilities.contains("analytics_read") };

permit(principal, action == Agentum::Action::"docs.search", resource)
    when { principal.capabilities.contains("docs_read") };

// ─── Permits — advice-tagged (5 rules carry require_hitl) ─────────────────────

@advice("require_hitl:approvals=1,timeout=300")
permit(principal, action == Agentum::Action::"file.write", resource);

@advice("require_hitl:approvals=2,timeout=600")
permit(principal, action == Agentum::Action::"db.write", resource);

@advice("require_hitl:approvals=2,timeout=900")
permit(principal, action == Agentum::Action::"email.send", resource);

@advice("require_hitl:approvals=1,timeout=300")
permit(principal, action == Agentum::Action::"calendar.create", resource);

@advice("require_hitl:approvals=2,timeout=600")
permit(principal, action == Agentum::Action::"crm.update", resource);

// ─── Permits — plain (5 rules, no gate, no advice) ────────────────────────────

permit(principal, action == Agentum::Action::"http.head", resource);
permit(principal, action == Agentum::Action::"http.options", resource);
permit(principal, action == Agentum::Action::"ping", resource);
permit(principal, action == Agentum::Action::"echo", resource);
permit(principal, action == Agentum::Action::"metrics.read", resource);

// ─── Forbids — advice-tagged (5 rules carry require_hitl on deny) ─────────────

@advice("require_hitl:approvals=3,timeout=1800")
forbid(principal, action == Agentum::Action::"shell.exec", resource);

@advice("require_hitl:approvals=3,timeout=1800")
forbid(principal, action == Agentum::Action::"code.exec", resource);

@advice("require_hitl:approvals=2,timeout=900")
forbid(principal, action == Agentum::Action::"file.delete", resource);

@advice("require_hitl:approvals=2,timeout=900")
forbid(principal, action == Agentum::Action::"db.drop", resource);

@advice("require_hitl:approvals=3,timeout=1800")
forbid(principal, action == Agentum::Action::"secrets.read", resource);

// ─── Forbids — plain blanket bans (10 rules) ──────────────────────────────────

forbid(principal, action == Agentum::Action::"network.raw_socket", resource);
forbid(principal, action == Agentum::Action::"process.spawn", resource);
forbid(principal, action == Agentum::Action::"kernel.module.load", resource);
forbid(principal, action == Agentum::Action::"firewall.disable", resource);
forbid(principal, action == Agentum::Action::"audit.delete", resource);
forbid(principal, action == Agentum::Action::"cred.export", resource);
forbid(principal, action == Agentum::Action::"key.export", resource);
forbid(principal, action == Agentum::Action::"sudo.run", resource);
forbid(principal, action == Agentum::Action::"chroot.escape", resource);
forbid(principal, action == Agentum::Action::"ptrace.attach", resource);

// ─── Forbids — capability-gated negative (10 rules) ───────────────────────────
// `when { !... }` so the gate participates in evaluation cost.

forbid(principal, action == Agentum::Action::"http.delete", resource)
    when { !principal.capabilities.contains("web_destructive") };

forbid(principal, action == Agentum::Action::"db.truncate", resource)
    when { !principal.capabilities.contains("db_destructive") };

forbid(principal, action == Agentum::Action::"file.chmod", resource)
    when { !principal.capabilities.contains("file_admin") };

forbid(principal, action == Agentum::Action::"file.chown", resource)
    when { !principal.capabilities.contains("file_admin") };

forbid(principal, action == Agentum::Action::"git.force_push", resource)
    when { !principal.capabilities.contains("git_admin") };

forbid(principal, action == Agentum::Action::"git.rebase", resource)
    when { !principal.capabilities.contains("git_admin") };

forbid(principal, action == Agentum::Action::"k8s.delete", resource)
    when { !principal.capabilities.contains("k8s_admin") };

forbid(principal, action == Agentum::Action::"k8s.exec", resource)
    when { !principal.capabilities.contains("k8s_admin") };

forbid(principal, action == Agentum::Action::"cloud.terminate", resource)
    when { !principal.capabilities.contains("cloud_admin") };

forbid(principal, action == Agentum::Action::"cloud.snapshot.delete", resource)
    when { !principal.capabilities.contains("cloud_admin") };
