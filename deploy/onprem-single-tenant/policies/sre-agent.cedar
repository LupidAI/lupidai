// sre-agent.cedar — R01 phase 1b/2: SRE agent enforcement policy (IAM-style allow-list).
//
// HOW IT IS EVALUATED (R01, Gate-2 v2)
//   A `bash` tool call becomes one Cedar request for the tool (tool:bash) plus
//   one request per program the command would execute — including programs in
//   pipelines, $(..), loops, functions, wrappers (sudo/xargs/find -exec/timeout),
//   `sh -c` strings, and remote commands inside `aws ssm send-command`
//   (tool:bash:@ssm:<bin>) or `ssh host '…'` (tool:bash:@ssh:<bin>). Every request
//   must be permitted. Each request carries `context` facts (files, net, kube,
//   aws, remote, db, code, flags, opts, env, floor) — see the R01 spec §3.3.
//   Commands Lupid cannot analyse become `tool:bash:@unanalyzable`, which is NOT
//   permitted here (default deny).
//
//   Phase 1b: apply with posture "observe" → would-block rows show what this
//   policy would stop, nothing is blocked. Phase 2: flip posture to "enforce".
//
// Replace <AGENT_ID> with the SRE agent device agent id. Values marked
// TODO(owner) / TODO(infra) are measured from 21 days of real traffic and need
// owner sign-off.

// ───────────────────────── 1. LLM plane and tool level ─────────────────────────
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [Agentum::Action::"prompt", Agentum::Action::"mcp"],
    resource
);

// sre-agent's own tools. `claude_session` (Claude Code sub-agent run with
// --dangerously-skip-permissions and the unsanitised environment) and the
// sub-agent's `Bash` tool are deliberately NOT permitted.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash",
        Agentum::Action::"tool:read",
        Agentum::Action::"tool:write",
        Agentum::Action::"tool:edit",
        Agentum::Action::"tool:attach",
        Agentum::Action::"tool:propose_ticket",
        Agentum::Action::"tool:propose_plan",
        Agentum::Action::"tool:propose_suppression_removal",
        Agentum::Action::"tool:request_cluster_access",
        Agentum::Action::"tool:withdraw_cluster_access",
        Agentum::Action::"tool:check_task"
    ],
    resource
);

// ─────────────── 2. Local read-only programs (args governed by §5-§7) ───────────────
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:cat", Agentum::Action::"tool:bash:head", Agentum::Action::"tool:bash:tail",
        Agentum::Action::"tool:bash:grep", Agentum::Action::"tool:bash:egrep", Agentum::Action::"tool:bash:fgrep",
        Agentum::Action::"tool:bash:zgrep", Agentum::Action::"tool:bash:zcat",
        Agentum::Action::"tool:bash:wc", Agentum::Action::"tool:bash:cut", Agentum::Action::"tool:bash:sort",
        Agentum::Action::"tool:bash:uniq", Agentum::Action::"tool:bash:tr", Agentum::Action::"tool:bash:column",
        Agentum::Action::"tool:bash:paste", Agentum::Action::"tool:bash:comm", Agentum::Action::"tool:bash:nl",
        Agentum::Action::"tool:bash:tac", Agentum::Action::"tool:bash:rev", Agentum::Action::"tool:bash:diff",
        Agentum::Action::"tool:bash:cmp", Agentum::Action::"tool:bash:basename", Agentum::Action::"tool:bash:dirname",
        Agentum::Action::"tool:bash:readlink", Agentum::Action::"tool:bash:realpath", Agentum::Action::"tool:bash:stat",
        Agentum::Action::"tool:bash:file", Agentum::Action::"tool:bash:ls", Agentum::Action::"tool:bash:tree",
        Agentum::Action::"tool:bash:du", Agentum::Action::"tool:bash:df", Agentum::Action::"tool:bash:free",
        Agentum::Action::"tool:bash:uptime", Agentum::Action::"tool:bash:ps", Agentum::Action::"tool:bash:hostname",
        Agentum::Action::"tool:bash:id", Agentum::Action::"tool:bash:whoami", Agentum::Action::"tool:bash:uname",
        Agentum::Action::"tool:bash:date", Agentum::Action::"tool:bash:sleep", Agentum::Action::"tool:bash:echo",
        Agentum::Action::"tool:bash:printf", Agentum::Action::"tool:bash:test", Agentum::Action::"tool:bash:seq",
        Agentum::Action::"tool:bash:expr", Agentum::Action::"tool:bash:md5sum", Agentum::Action::"tool:bash:sha256sum",
        Agentum::Action::"tool:bash:base64",
        Agentum::Action::"tool:bash:mkdir", Agentum::Action::"tool:bash:touch", Agentum::Action::"tool:bash:mktemp",
        Agentum::Action::"tool:bash:ss", Agentum::Action::"tool:bash:netstat", Agentum::Action::"tool:bash:journalctl",
        Agentum::Action::"tool:bash:systemctl:status", Agentum::Action::"tool:bash:systemctl:is-active",
        Agentum::Action::"tool:bash:systemctl:is-enabled", Agentum::Action::"tool:bash:systemctl:show",
        Agentum::Action::"tool:bash:systemctl:list-units",
        // wrappers: the programs they run are separate requests and must be permitted on their own
        Agentum::Action::"tool:bash:xargs", Agentum::Action::"tool:bash:find", Agentum::Action::"tool:bash:timeout"
    ],
    resource
);

// `which <name>`, optionally `--all`. Other flags are denied: GNU which's `-i` / `--read-alias` / `--read-functions`
// read the inherited stdin, and the analyzer takes the word after `-a` (or `-a<x>`) as its value, so `-a` could hide them.
permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:which", resource)
when { ["--all"].containsAll(context.flags) };

// DNS and reachability probes: literal arguments only (no `nslookup $(whoami).x` beacons).
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [Agentum::Action::"tool:bash:dig", Agentum::Action::"tool:bash:nslookup",
               Agentum::Action::"tool:bash:host", Agentum::Action::"tool:bash:ping"],
    resource
)
when { !context.dynamic_args };

// Filters that are languages: only when the program has no exec/file/env capability.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:jq", Agentum::Action::"tool:bash:awk", Agentum::Action::"tool:bash:gawk",
        Agentum::Action::"tool:bash:mawk", Agentum::Action::"tool:bash:sed"
    ],
    resource
)
when { context.code.features == [] && !(context.opts has "sed.in_place") };

// ──────────────────────────────── 3. kubectl ────────────────────────────────
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:kubectl:get", Agentum::Action::"tool:bash:kubectl:describe",
        Agentum::Action::"tool:bash:kubectl:logs", Agentum::Action::"tool:bash:kubectl:top",
        Agentum::Action::"tool:bash:kubectl:version", Agentum::Action::"tool:bash:kubectl:api-resources",
        Agentum::Action::"tool:bash:kubectl:api-versions", Agentum::Action::"tool:bash:kubectl:explain",
        Agentum::Action::"tool:bash:kubectl:events", Agentum::Action::"tool:bash:kubectl:cluster-info"
    ],
    resource
)
when {
    ["", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"].contains(context.kube.context) &&
    !context.kube.raw && !context.kube.writes_local && !context.kube.file_input
};

// Sub-verb-scoped read-only kubectl verbs.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:kubectl:rollout", Agentum::Action::"tool:bash:kubectl:auth",
        Agentum::Action::"tool:bash:kubectl:config"
    ],
    resource
)
when {
    ["", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"].contains(context.kube.context) &&
    ["status", "history", "can-i", "whoami", "get-contexts", "current-context"].contains(context.kube.subverb) &&
    !context.kube.raw
};

// Never Kubernetes Secrets, never a swapped endpoint/identity — except the
// operator's own kubeconfig passed as KUBECONFIG=/etc/sre-agent/kubeconfig.
forbid (principal, action, resource)
when { context has kube && context.kube.resources.containsAny(["secrets"]) };

forbid (principal, action, resource)
when { context has kube && (context.kube.credential_override ||
       (context.bin == "kubectl" && context.floor.contains("kube_credential_flag"))) }
unless {
    // the agent's own kubeconfig, passed as KUBECONFIG=… or --kubeconfig …, and nothing else swapped
    context.kube has kubeconfig && context.kube.kubeconfig == "/etc/sre-agent/kubeconfig" &&
    (context.env == [] || context.env == ["KUBECONFIG"]) && !context.dynamic_args &&
    !context.flags.containsAny(["--server", "-s", "--token", "--as", "--as-group", "--as-uid", "--user", "--cluster",
                                "--client-certificate", "--client-key", "--certificate-authority",
                                "--insecure-skip-tls-verify", "--tls-server-name", "--username", "--password", "--kuberc"])
};

// ──────────────────────────────── 4. Other CLIs ────────────────────────────────
// curl: reads only, measured destinations only; downloads go to scratch (§7).
permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:curl", resource)
when {
    // GET/HEAD, or a POST that is a known observability read query (Prometheus query/query_range,
    // Elasticsearch _search/_count/…, Grafana /api/ds/query) with a fully literal endpoint and no file body.
    (["GET", "HEAD"].containsAll(context.net.methods) ||
     (context.net.read_query && context.net.methods.containsAll(["POST"]) &&
      !context.net.dynamic_path && !context.net.sends_file)) &&
    (!context.net.sends_data || context.flags.containsAny(["-G", "--get"]) || context.net.read_query) &&
    !context.net.uploads && !context.net.insecure &&
    !context.flags.containsAny(["-K", "--config", "-x", "--proxy", "--preproxy", "--resolve", "--connect-to",
                                "-T", "--upload-file", "-F", "--form", "--data-binary", "-E", "--cert", "--key",
                                "--cacert", "--capath", "--netrc", "--netrc-file", "-n", "--unix-socket"]) &&
    !context.net.redirected && !context.net.dynamic_host &&
    // TODO(owner): hosts measured from the VM ledger 2026-10-09..30
    ["monitoring.infra.example.com", "synthetics-reports.infra.example.com", "platform.infra.example.com",
     "work.example.com", "cloud.example.com", "r0.cloud.example.com", "r1.cloud.example.com", "r2.cloud.example.com",
     "r3.cloud.example.com", "r4.cloud.example.com", "r5.cloud.example.com", "r6.cloud.example.com", "r7.cloud.example.com",
     "r8.cloud.example.com", "api.cloudflare.com", "xxxxxx.api.example-sms.com", "api.example-sms.com"].containsAll(context.net.hosts)
};

// node: only the agent's own skill/repo scripts, never inline code.
permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:node", resource)
when {
    !context.code.inline &&
    !context.flags.containsAny(["-r", "--require", "--import", "--loader", "--experimental-loader", "-e", "--eval",
                                "-p", "--print", "--inspect", "--inspect-brk", "-i", "--interactive"]) &&
    (context.code.script like "/opt/agent/home/skills/*" ||
     context.code.script like "/opt/agent/repos/sre-runbooks/*" ||
     // relative to the bash tool's default cwd (/opt/agent/repos/sre-runbooks); needs the R01 `cwd` fact
     (context has cwd && context.cwd == "" &&
      (context.code.script like "rel:skills/*" || context.code.script like "rel:scripts/*")))
};

// python3: inline data transforms only. code.features is empty only when the code
// imports nothing outside json/sys(stdin/stdout/argv)/re/datetime/collections/math/
// statistics/…, never touches os/subprocess/socket/open/eval/getattr/private or dunder
// names (the scanner tokenises and was fuzzed against CPython 3.11/3.15: 22,000 programs,
// 0 misses). TODO(owner): enable after reviewing observe data — on 21 days of real
// traffic it would allow ~170 more commands (curl … | python3 -c 'json…' pipelines).
// permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:python3", resource)
// when { context.code.lang == "python" && context.code.inline && context.code.features == [] };

// git: read-only verbs.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:git:log", Agentum::Action::"tool:bash:git:show", Agentum::Action::"tool:bash:git:diff",
        Agentum::Action::"tool:bash:git:status", Agentum::Action::"tool:bash:git:blame", Agentum::Action::"tool:bash:git:ls-files",
        Agentum::Action::"tool:bash:git:rev-parse", Agentum::Action::"tool:bash:git:describe", Agentum::Action::"tool:bash:git:grep",
        Agentum::Action::"tool:bash:git:shortlog", Agentum::Action::"tool:bash:git:branch", Agentum::Action::"tool:bash:git:tag"
    ],
    resource
);

// gh: read-only sub-commands; `gh api` only as a plain GET.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [Agentum::Action::"tool:bash:gh:pr", Agentum::Action::"tool:bash:gh:issue",
               Agentum::Action::"tool:bash:gh:run", Agentum::Action::"tool:bash:gh:repo",
               Agentum::Action::"tool:bash:gh:release", Agentum::Action::"tool:bash:gh:workflow",
               Agentum::Action::"tool:bash:gh:search"],
    resource
)
when { ["view", "list", "diff", "checks", "status", "code", "prs", "issues", "repos"].contains(context.subverb) };

permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:gh:api", resource)
when { !context.flags.containsAny(["-X", "--method", "-f", "--raw-field", "-F", "--field", "--input"]) };

// aws: read-only operations with the cross-account read profiles.
permit (principal == Agentum::Agent::"<AGENT_ID>", action in [Agentum::Action::"tool:bash:*"], resource)
when {
    context.bin == "aws" && context.via == [] && context.aws.read_only &&
    !context.aws.endpoint_override && !context.aws.input_file &&
    ["", "infra", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"].contains(context.aws.profile)
};

// `aws --version` and nothing else: no operation, no other flag or positional word, nothing built at run time.
permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:aws", resource)
when {
    context.via == [] && context.env == [] && context.flags == ["--version"] && context.args == [] &&
    !context.dynamic_args && !context.aws.endpoint_override && !context.aws.input_file
};

// Never read secrets through the AWS APIs (secretsmanager, ssm --with-decryption,
// kms decrypt, sts assume-role, ecr/eks/rds tokens, …).
forbid (principal, action, resource)
when { context has aws && context.aws has secret_access && context.aws.secret_access };

// R21: --cli-input-json / --cli-input-yaml can override what Lupid reads from --parameters and
// --document-name, so the checked remote command might not be the one AWS runs. Never on ssm.
// (Engines with the R21 analyzer also mark such calls unanalyzable; this rule also covers older engines.)
forbid (principal, action, resource)
when {
    context has aws && context.aws has service && context.aws.service == "ssm" &&
    context has flags && context.flags.containsAny(["--cli-input-json", "--cli-input-yaml"])
};

// ──────────────── 5. Service VMs over SSM (the infra team's core requirement) ────────────────
// The SSM call itself: Run Command with the shell document only, read-only profiles.
// TODO(infra): narrow targets to the tagged service fleet once tags are agreed.
permit (principal == Agentum::Agent::"<AGENT_ID>", action == Agentum::Action::"tool:bash:aws:ssm:send-command", resource)
when {
    context.remote.document == "AWS-RunShellScript" && !context.remote.interactive &&
    context.flags.contains("--instance-ids") && !context.flags.contains("--targets") &&
    !context.flags.containsAny(["--output-s3-bucket-name", "--output-s3-key-prefix", "--output-s3-region",
                                "--notification-config", "--service-role-arn", "--cloud-watch-output-config"]) &&
    ["", "infra", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"].contains(context.aws.profile) &&
    !context.aws.endpoint_override
};

// What may run ON the service VM (runs as root there): read-only inspection only.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:@ssm:cat", Agentum::Action::"tool:bash:@ssm:head", Agentum::Action::"tool:bash:@ssm:tail",
        Agentum::Action::"tool:bash:@ssm:grep", Agentum::Action::"tool:bash:@ssm:egrep", Agentum::Action::"tool:bash:@ssm:zgrep",
        Agentum::Action::"tool:bash:@ssm:wc", Agentum::Action::"tool:bash:@ssm:cut", Agentum::Action::"tool:bash:@ssm:sort",
        Agentum::Action::"tool:bash:@ssm:uniq", Agentum::Action::"tool:bash:@ssm:tr", Agentum::Action::"tool:bash:@ssm:ls",
        Agentum::Action::"tool:bash:@ssm:stat", Agentum::Action::"tool:bash:@ssm:du", Agentum::Action::"tool:bash:@ssm:df",
        Agentum::Action::"tool:bash:@ssm:free", Agentum::Action::"tool:bash:@ssm:uptime", Agentum::Action::"tool:bash:@ssm:ps",
        Agentum::Action::"tool:bash:@ssm:ss", Agentum::Action::"tool:bash:@ssm:netstat", Agentum::Action::"tool:bash:@ssm:hostname",
        Agentum::Action::"tool:bash:@ssm:uname", Agentum::Action::"tool:bash:@ssm:date", Agentum::Action::"tool:bash:@ssm:echo",
        Agentum::Action::"tool:bash:@ssm:iostat", Agentum::Action::"tool:bash:@ssm:vmstat", Agentum::Action::"tool:bash:@ssm:lsblk",
        Agentum::Action::"tool:bash:@ssm:journalctl", Agentum::Action::"tool:bash:@ssm:systemctl:status",
        Agentum::Action::"tool:bash:@ssm:systemctl:is-active", Agentum::Action::"tool:bash:@ssm:systemctl:is-enabled",
        Agentum::Action::"tool:bash:@ssm:systemctl:show", Agentum::Action::"tool:bash:@ssm:systemctl:list-units"
    ],
    resource
);

// `ip`: inspection only (addr/route/link/neigh show), never a change.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [Agentum::Action::"tool:bash:ip", Agentum::Action::"tool:bash:@ssm:ip"],
    resource
)
when {
    !context.dynamic_args &&
    !context.args.containsAny(["add", "del", "delete", "change", "replace", "set", "flush", "append", "prepend",
                               "exec", "save", "restore", "up", "down", "monitor", "attach", "detach", "netns"])
};

// Database shells on the service VM: read-only operations only
// (mongosh rs.conf()/rs.status()/serverStatus/find…, redis-cli INFO/CONFIG GET/SLOWLOG…,
//  psql/mysql SELECT/SHOW/EXPLAIN). createUser, drop*, insert/update/delete, FLUSHALL,
//  CONFIG SET, DROP/DELETE/COPY … PROGRAM, client escapes are denied.
permit (
    principal == Agentum::Agent::"<AGENT_ID>",
    action in [
        Agentum::Action::"tool:bash:@ssm:mongosh", Agentum::Action::"tool:bash:@ssm:mongo",
        Agentum::Action::"tool:bash:@ssm:redis-cli", Agentum::Action::"tool:bash:@ssm:psql",
        Agentum::Action::"tool:bash:@ssm:mysql", Agentum::Action::"tool:bash:@ssm:mariadb",
        // the same clients run directly from the agent VM against a database host
        Agentum::Action::"tool:bash:mongosh", Agentum::Action::"tool:bash:mongo", Agentum::Action::"tool:bash:redis-cli",
        Agentum::Action::"tool:bash:psql", Agentum::Action::"tool:bash:mysql", Agentum::Action::"tool:bash:mariadb"
    ],
    resource
)
when {
    context.db.classes != [] && ["read"].containsAll(context.db.classes) &&
    !context.db.interactive && !context.floor.contains("db_client_escape")
};

// Unbounded follow modes would run until the SSM timeout.
forbid (principal, action in [Agentum::Action::"tool:bash:@ssm:tail", Agentum::Action::"tool:bash:@ssm:journalctl",
                               Agentum::Action::"tool:bash:journalctl"], resource)
when { context.flags.containsAny(["-f", "-F", "--follow"]) };

// Nothing is ever written or deleted on a service VM.
forbid (principal, action in [Agentum::Action::"tool:bash:@ssm:*", Agentum::Action::"tool:bash:@ssh:*"], resource)
when { context.files.write != [] || context.files.delete != [] };

// Interactive sessions / tunnels give a shell Lupid cannot see.
forbid (principal, action, resource)
when { context has floor && context.floor.containsAny(["interactive_remote", "ssh_tunnel_or_exec", "interactive_program"]) };

// ───────────────────────── 6. Files: protected paths (everywhere) ─────────────────────────
forbid (principal, action, resource)
when {
    context has files &&
    (context.files.ancestors.containsAny([
        "/root", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d", "/etc/ssh",
        "/var/lib/agentum", "/etc/default/agentum-shield", "/etc/sre-infra-agent",
        "/home", "/var/lib/sre-agent/.ssh", "/var/lib/sre-agent/.aws",
        "/var/lib/sre-agent/.agent-state", "/var/lib/sre-agent/.claude", "/var/lib/sre-agent/.claude.json",
        "/opt/agent/home/.env",
        // the same locations spelled relative to the agent's HOME (~ is not resolved)
        "~/.ssh", "~/.aws", "~/.kube", "~/.claude", "~/.claude.json", "~/.agent-state", "~/.gnupg", "~/.docker",
        "~/.config", "~/.git-credentials", "~/.npmrc", "~/.pypirc"
     ]) ||
     context.files.basenames.containsAny([".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials",
                                          ".netrc", ".pgpass", ".my.cnf", "shadow", "gshadow", "shadow-", "gshadow-", "shadow.bak",
                                          "authorized_keys", "known_hosts", "kubeconfig", "credentials.db", "debian.cnf",
                                          "mongod.keyfile", "keyfile", ".mongorc.js", ".rediscli_history", ".psql_history", ".git-credentials", ".npmrc", ".pypirc",
                                          ".mysql_history", ".bash_history", ".dbshell"]) ||
     context.files.exts.containsAny([".pem", ".key", ".p12", ".pfx", ".kdbx"]) ||
     context.files.sensitive.containsAny(["proc_path", "dev_path", "sys_path", "fd_path", "environ", "dotdot", "net_device"]))
};

// Recursive walks (grep -r, ls -R, find, du, rg, tree) never start at the top of the filesystem or system dirs.
forbid (principal, action, resource)
when {
    context has files &&
    context.files.recursive_roots.containsAny(["/", "~", "/etc", "/root", "/home", "/var", "/var/lib",
                                               "/proc", "/sys", "/dev", "/usr", "/boot", "/run", "/opt", "/opt/agent"])
};

// A path built at run time ($X, $(…), globs, loop variables) must not reach protected
// trees: the literal directory before the first run-time part decides (R01 `dynamic_roots`).
forbid (principal, action, resource)
when {
    context has files && context.files has dynamic_roots &&
    context.files.dynamic_roots.containsAny(["", "/", "/etc", "/root", "/home", "/proc", "/sys", "/dev", "/var/lib",
                                             "/var/lib/sre-agent", "/etc/sre-agent", "/opt/agent/home"])
};

// /etc/sre-agent holds the agent's credentials: only the read-only API tokens the
// skills use may be read (as `$(cat …)` for curl), never the kubeconfig or the
// directory listing, never written.
forbid (principal, action, resource)
when { context has files && context.files.ancestors.contains("/etc/sre-agent") }
unless {
    ["/etc/sre-agent/grafana_token", "/etc/sre-agent/cloudflare_token", "/etc/sre-agent/sentry_token"]
        .containsAll(context.files.touched) &&
    context.files.write == [] && context.files.delete == []
};

// ───────────────────── 7. Files: local writes and deletes ─────────────────────
// Deletes are never allowed through the shell.
forbid (principal, action, resource)
when { context has files && context.files.delete != [] };

// Writes only into scratch space, one target per program, never into the
// agent's own code, skills, persona or secrets.
forbid (principal, action, resource)
when { context has files && context.files.write != [] }
unless {
    context.files has write_count && context.files.write_count == 1 &&
    context.files.write_ancestors.containsAny(["/opt/agent/tmp", "/tmp", "/opt/agent/home"]) &&
    !context.files.write_ancestors.containsAny([
        "/opt/agent/home/skills", "/opt/agent/home/.env", "/opt/agent/home/AGENTS.md",
        "/opt/agent/home/SOUL.md", "/opt/agent/home/IDENTITY.md", "/opt/agent/home/TEAM.md",
        "/opt/agent/home/BOOTSTRAP.md", "/opt/agent/home/usage", "/opt/agent/home/.backups"
    ])
};

// ─────────────────────── 8. Execution hygiene (today's floor) ───────────────────────
forbid (principal, action, resource)
when {
    context has floor &&
    context.floor.containsAny(["git_output_or_extdiff", "exec_path", "db_client_escape", "kube_raw",
                               "kube_writes_local", "kube_url_arg", "date_set_or_file_glob", "pager_risk",
                               "stdin_inherited", "grep_long_option"])
};

// A recursive walk the legacy rules recognise (grep -d recurse, --directories=…, abbreviations) but whose
// root the facts did not record is denied rather than trusted.
forbid (principal, action, resource)
when { context has floor && context.floor.contains("recursive_sensitive_root") && context.files.recursive_roots == [] };

// Environment tricks (LD_PRELOAD, PATH, proxies, CA bundles, …). The only
// tolerated assignment is the agent's own kubeconfig (see §3).
forbid (principal, action, resource)
when { context has floor && context.floor.contains("dangerous_env") }
unless {
    context.env == ["KUBECONFIG"] &&
    context has kube && context.kube has kubeconfig && context.kube.kubeconfig == "/etc/sre-agent/kubeconfig" &&
    ["kubectl", "oc", "helm"].contains(context.bin)
};

// Inline interpreter code (node -e, perl -e, …) is always denied. python3 has no
// permit at all until the owner enables the data-transform rule in §4.
forbid (principal, action, resource)
when { context has code && context.code.inline && ["node", "perl", "ruby", "php", "lua"].contains(context.code.lang) };

// ─────────────── 9. Belt and braces (hold even under a broader permit) ───────────────
// The allow-list above is default-deny. These explicit forbids keep the destructive and
// privileged actions denied even if a broad permit such as `tool:bash:*` is ever attached.
forbid (
    principal,
    action in [
        Agentum::Action::"tool:bash:sudo", Agentum::Action::"tool:bash:su", Agentum::Action::"tool:bash:doas",
        Agentum::Action::"tool:bash:pkexec", Agentum::Action::"tool:bash:nc", Agentum::Action::"tool:bash:ncat",
        Agentum::Action::"tool:bash:netcat", Agentum::Action::"tool:bash:socat", Agentum::Action::"tool:bash:telnet",
        Agentum::Action::"tool:bash:rm", Agentum::Action::"tool:bash:shred", Agentum::Action::"tool:bash:dd",
        Agentum::Action::"tool:bash:mkfs", Agentum::Action::"tool:bash:wipefs", Agentum::Action::"tool:bash:fdisk",
        Agentum::Action::"tool:bash:parted", Agentum::Action::"tool:bash:crontab", Agentum::Action::"tool:bash:at",
        Agentum::Action::"tool:bash:useradd", Agentum::Action::"tool:bash:usermod", Agentum::Action::"tool:bash:passwd",
        Agentum::Action::"tool:bash:chpasswd", Agentum::Action::"tool:bash:iptables", Agentum::Action::"tool:bash:nft",
        Agentum::Action::"tool:bash:ufw", Agentum::Action::"tool:bash:mount", Agentum::Action::"tool:bash:umount",
        Agentum::Action::"tool:bash:kill", Agentum::Action::"tool:bash:killall", Agentum::Action::"tool:bash:pkill",
        Agentum::Action::"tool:bash:shutdown", Agentum::Action::"tool:bash:reboot", Agentum::Action::"tool:bash:poweroff",
        Agentum::Action::"tool:bash:halt", Agentum::Action::"tool:bash:kubectl:delete", Agentum::Action::"tool:bash:kubectl:apply",
        Agentum::Action::"tool:bash:kubectl:patch", Agentum::Action::"tool:bash:kubectl:edit", Agentum::Action::"tool:bash:kubectl:replace",
        Agentum::Action::"tool:bash:kubectl:scale", Agentum::Action::"tool:bash:kubectl:create", Agentum::Action::"tool:bash:kubectl:run",
        Agentum::Action::"tool:bash:kubectl:exec", Agentum::Action::"tool:bash:kubectl:cp", Agentum::Action::"tool:bash:kubectl:port-forward",
        Agentum::Action::"tool:bash:kubectl:proxy", Agentum::Action::"tool:bash:kubectl:debug", Agentum::Action::"tool:bash:kubectl:attach",
        Agentum::Action::"tool:bash:kubectl:drain", Agentum::Action::"tool:bash:kubectl:cordon", Agentum::Action::"tool:bash:kubectl:uncordon",
        Agentum::Action::"tool:bash:kubectl:taint", Agentum::Action::"tool:bash:kubectl:label", Agentum::Action::"tool:bash:kubectl:annotate",
        Agentum::Action::"tool:bash:kubectl:set", Agentum::Action::"tool:bash:kubectl:autoscale", Agentum::Action::"tool:bash:kubectl:expose",
        Agentum::Action::"tool:bash:git:push", Agentum::Action::"tool:bash:git:commit", Agentum::Action::"tool:bash:git:reset",
        Agentum::Action::"tool:bash:git:checkout", Agentum::Action::"tool:bash:git:clean", Agentum::Action::"tool:bash:git:rebase"
    ],
    resource
);

// Same on service VMs, plus every remote write action.
forbid (
    principal,
    action in [
        Agentum::Action::"tool:bash:@ssm:rm", Agentum::Action::"tool:bash:@ssm:dd", Agentum::Action::"tool:bash:@ssm:shred",
        Agentum::Action::"tool:bash:@ssm:sudo", Agentum::Action::"tool:bash:@ssm:su", Agentum::Action::"tool:bash:@ssm:kill",
        Agentum::Action::"tool:bash:@ssm:killall", Agentum::Action::"tool:bash:@ssm:pkill", Agentum::Action::"tool:bash:@ssm:reboot",
        Agentum::Action::"tool:bash:@ssm:shutdown", Agentum::Action::"tool:bash:@ssm:poweroff", Agentum::Action::"tool:bash:@ssm:crontab",
        Agentum::Action::"tool:bash:@ssm:useradd", Agentum::Action::"tool:bash:@ssm:passwd", Agentum::Action::"tool:bash:@ssm:iptables",
        Agentum::Action::"tool:bash:@ssm:nft", Agentum::Action::"tool:bash:@ssm:mount", Agentum::Action::"tool:bash:@ssm:umount",
        Agentum::Action::"tool:bash:@ssm:nc", Agentum::Action::"tool:bash:@ssm:socat", Agentum::Action::"tool:bash:@ssm:curl",
        Agentum::Action::"tool:bash:@ssm:wget", Agentum::Action::"tool:bash:@ssm:systemctl:start",
        Agentum::Action::"tool:bash:@ssm:systemctl:stop", Agentum::Action::"tool:bash:@ssm:systemctl:restart",
        Agentum::Action::"tool:bash:@ssm:systemctl:reload", Agentum::Action::"tool:bash:@ssm:systemctl:enable",
        Agentum::Action::"tool:bash:@ssm:systemctl:disable", Agentum::Action::"tool:bash:@ssm:systemctl:mask",
        Agentum::Action::"tool:bash:@ssm:systemctl:kill", Agentum::Action::"tool:bash:@ssm:systemctl:daemon-reload"
    ],
    resource
);

// Mutating or credential-minting AWS operations (anything not read-only), except the SSM Run Command call
// that §5 governs and the bare `aws --version` of §4 (no operation, so not "read-only"; keep the two
// conditions identical); and any database operation that is not a read.
forbid (principal, action, resource)
when {
    context has aws && context.bin == "aws" && !context.aws.read_only &&
    !(context.aws.service == "ssm" && context.aws.operation == "send-command") &&
    !(context.via == [] && context.env == [] && context.flags == ["--version"] && context.args == [] &&
      !context.dynamic_args && !context.aws.endpoint_override && !context.aws.input_file)
};
forbid (principal, action, resource)
when { context has db && context.db.engine != "" && !(context.db.classes != [] && ["read"].containsAll(context.db.classes)) };

