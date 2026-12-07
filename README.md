<p align="center">
  <a href="https://docs.lupid.ai">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.svg">
      <img src=".github/assets/banner-light.svg" alt="Lupid" width="100%">
    </picture>
  </a>
</p>

<h3 align="center">
  Your agent will eventually try something you didn't write.<br>
  Lupid decides whether it gets to.
</h3>

<p align="center">
  <a href="https://docs.lupid.ai">Docs</a>
  &nbsp;·&nbsp;
  <a href="#run-it">Run it</a>
  &nbsp;·&nbsp;
  <a href="#the-policy-is-the-product">Policies</a>
  &nbsp;·&nbsp;
  <a href="https://docs.lupid.ai/api/">API</a>
  &nbsp;·&nbsp;
  <a href="LICENSE">License</a>
</p>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/hero-light.svg">
    <img src=".github/assets/hero-light.svg" alt="An agent attempts five actions. Lupid allows a file read, denies a write to /etc, denies a shell command that would upload AWS credentials, denies a destructive GitHub MCP call, and holds an HTTP DELETE until two people approve it." width="100%">
  </picture>
  <br>
  <sub>One agent, one afternoon, five decisions. They all come from <a href="#the-policy-is-the-product">the policy below</a>.</sub>
</p>

<br>

You gave a model a shell, a GitHub token and a handful of MCP servers. You tested the happy path, and it was lovely.

Then a prompt shows up that nobody planned for. Maybe it's a web page the agent read, the one with "ignore your previous instructions" buried in white-on-white text. The model decides the next sensible step is to delete something, or to post your credentials somewhere you've never heard of. Your system prompt asked it nicely not to. That's all it did.

**Lupid sits on the path the call actually takes and checks it against a policy you wrote.** Every tool call, MCP call and outbound HTTP request is checked. Allowed calls go through. Denied calls don't, and the model's request never reaches your code. Either way, the decision goes in the audit log with the rule that made it.

The source is public, you run it yourself, and it doesn't care which model, framework or runtime your agent uses.

## The policy is the product

Policies are [Cedar](https://www.cedarpolicy.com), the language AWS built for authorization. They're readable, diffable, and boring in the best way. Cedar denies anything nothing permits, and a `forbid` always beats a `permit`.

```cedar
// Start permissive while you learn what the agent actually does.
// You will tighten this later. Probably.
permit (principal, action, resource);

// No shell. Not today.
forbid (principal, action == Agentum::Action::"tool:Bash", resource);

// /etc is not a scratchpad.
forbid (principal, action == Agentum::Action::"tool:Write", resource)
when { context.arguments has file_path && context.arguments.file_path like "/etc/*" };

// Read-only GitHub, whatever the MCP server happens to offer.
forbid (principal, action in Agentum::Action::"tool:mcp:github:*", resource)
unless { ["get_issue", "list_issues", "search_code"].contains(context.mcp.tool) };

// Deletes wait for two humans. If nobody answers in ten minutes, the answer is no.
@advice("require_hitl:approvals=2,timeout=600")
forbid (principal, action == Agentum::Action::"http.delete", resource);
```

Policy changes get reviewed like code. `policy set` doesn't touch the live policy; it opens a revision, and someone else approves and applies it, in the dashboard or from the CLI:

```bash
agentum policy validate policy.cedar --agent-id <agent-uuid>
agentum policy set <agent-uuid> policy.cedar      # prints the revision_id

# Then a second admin:
agentum revision approve --revision <revision-id>
agentum revision apply --revision <revision-id>
```

You can't approve your own change, and approvals are signed with the tenant's approval key. The [revisions API](https://docs.lupid.ai/api/revisions/) covers the setup and the details.

The same rules apply wherever Lupid is enforcing, over one vocabulary of actions: `tool:Bash`, `mcp.tool.call`, `http.get`, and groups like `tool:mcp:github:*`. More examples live in [`policies/`](policies).

Around the policy engine you also get:

- **DLP on the wire.** Prompts, tool arguments and tool results are scanned for credentials and PII, then audited, redacted or blocked depending on severity.
- **Humans in the loop.** `require_hitl` parks an action until someone approves it, in the dashboard or from the CLI.
- **A kill switch per agent.** Every agent is registered with its own Ed25519 identity. Kill or quarantine one and its sessions are revoked.
- **Capability toggles.** Turn what an agent may do on or off per scope, without a redeploy. Policies see the result as `principal.capabilities`.
- **An audit trail you can hand to someone.** Decisions go to ClickHouse and into a per-tenant Merkle log, so edits and deletions show. Ship it to your SIEM.

## Three places to stand

Enforcement only works if it's in the way. Lupid can get in the way at three depths. Pick whichever fits the agent you have, or stack them.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/architecture-light.svg">
    <img src=".github/assets/architecture-light.svg" alt="Three enforcement planes (SDK, Engine, Endpoint) sit between the agent and the LLM APIs, MCP servers and tools it calls. Lupid Central sends them policy and decisions and receives audit events and approval requests." width="100%">
  </picture>
</p>

**Inside the process.** If you write the agent, add one `init()` call. The TypeScript SDK patches `fetch`, `node:http`, undici, the OpenAI and Anthropic clients and MCP clients. A denied tool call is cut out of the model's reply before your code can act on it.

**Next to it.** If you can configure the agent but not rewrite it, change its LLM base URL. `agentum-pdp` runs beside it, pulls a policy bundle from Central, decides locally, and fronts the model as a loopback reverse proxy.

**Underneath it.** If you can't touch the agent at all (a coding agent on a laptop, whatever runs on that build VM), install `agentum-shield`. It routes outbound TLS through a local proxy with its own CA, checks the tool calls in model responses, and can kill processes that match an exec rule. Linux only, for now.

All three report to **Lupid Central**: the API, the dashboard, the policy store, the approval queue and the audit pipeline. Central also runs an HTTPS forward proxy on `:7070` and an MCP gateway on `:7072`, for agents you'd rather route than instrument.

## Run it

You need Docker with Compose v2, `git` and `openssl`.

```bash
git clone https://github.com/LupidAI/lupidai.git
cd lupidai

# The stack refuses to start without these. Good.
cat > .env <<EOF
AGENTUM_ENCRYPTION_KEY_HEX=$(openssl rand -hex 32)
AGENTUM_CAPABILITY_SECRET_HEX=$(openssl rand -hex 32)
AGENTUM_OPERATOR_SECRET_HEX=$(openssl rand -hex 32)
AGENTUM_SERVICE_SECRET_HEX=$(openssl rand -hex 32)
ZITADEL_MASTERKEY=$(openssl rand -hex 16)
ZITADEL_ADMIN_PASSWORD=$(openssl rand -hex 12)
EOF
chmod 600 .env

docker compose up -d
```

The first run builds the Rust and Next.js images from source, and ScyllaDB takes its time waking up. Go make coffee. `docker compose ps` tells you when it's ready.

Then open **http://localhost:3000** and sign in as `admin@agentum.local`, with the `ZITADEL_ADMIN_PASSWORD` from your `.env`. The API answers on `http://localhost:7071` (`/health` to check, `/swagger-ui` to explore).

<details>
<summary><strong>What just started, and where</strong></summary>

<br>

| Service | Host port | What it's for |
| --- | --- | --- |
| `frontend` | `3000` | Dashboard |
| `agentum` | `7071` | REST API and Swagger UI |
| | `7070` | HTTPS forward-proxy gateway |
| | `7072` | MCP gateway |
| `postgres` | `127.0.0.1:5432` | Primary state. Migrations run at startup. |
| `clickhouse` | `127.0.0.1:8123`, `9000` | Audit events |
| `redis` | `127.0.0.1:6379` | Cache and token revocation |
| `scylla` | `127.0.0.1:9042` | Hot copies of sessions and leases |
| `zitadel` | `127.0.0.1:8080` | Sign-in for the dashboard. Set `ZITADEL_HOST_PORT` before first boot if 8080 is taken. |

Postgres and ClickHouse are required. Redis and ScyllaDB are optional when you run Central yourself. `docker compose down` stops everything; add `-v` to also delete the volumes, audit data included.

</details>

> [!IMPORTANT]
> This stack is for kicking the tyres. It speaks plain HTTP, uses fixed datastore passwords and relaxes the identity provider's password rules. For anything real, start from the [Helm chart](deploy/helm/agentum) and bring your own Postgres and ClickHouse.

> [!NOTE]
> Lupid is fail-closed out of the box. A brand-new agent has no policy, so every tool call it makes is denied until a policy for it has been approved and applied. That's deliberate. If you'd rather watch first, Central, the engine proxy and the endpoint all have an observe mode that records what *would* have been blocked.

## Wire up an agent

<details>
<summary><strong>Node.js agent, with the SDK</strong></summary>

<br>

The SDK lives in [`sdk/typescript`](sdk/typescript) as `@lupid/agentum-sdk` and needs Node.js 20 or later.

```bash
# In your clone: build and pack the SDK, then mint an API key. It's printed once.
(cd sdk/typescript && npm ci && npm run build && npm pack)
AGENTUM_OPERATOR_SECRET=$(grep '^AGENTUM_OPERATOR_SECRET_HEX=' .env | cut -d= -f2) \
  ./scripts/mint-admin-key.sh --email you@example.com --role operator

# In your app:
npm install /path/to/lupid/sdk/typescript/lupid-agentum-sdk-2.0.0.tgz
```

Give the agent an identity manifest. An empty one is fine to start. Save it as `agent.lupid.yaml` where your app starts:

```yaml
version: 1
dimensions: []
```

Then initialise before you create any LLM client:

```ts
import { init } from "@lupid/agentum-sdk";

// Reads AGENTUM_BASE_URL, AGENTUM_API_KEY and AGENTUM_AGENT_NAME.
await init();
```

```bash
export AGENTUM_BASE_URL=http://localhost:7071
export AGENTUM_API_KEY=<the key you minted>
export AGENTUM_AGENT_NAME=my-agent
```

The first call registers the agent by name. After that, every tool call waits up to 200 ms for a decision from Central, and a call that can't get one is denied. Point `AGENTUM_PDP_URL` at a local engine to decide closer to home.

OpenAI, Anthropic, Cohere, Gemini, Azure OpenAI, AWS Bedrock and the common OpenAI-compatible hosts are recognised out of the box. Add others with `AGENTUM_EXTRA_LLM_HOSTS`.

</details>

<details>
<summary><strong>Any agent with a configurable base URL, with the engine</strong></summary>

<br>

`agentum-pdp` denies everything until it has loaded a bundle from Central, then evaluates Cedar in process. You need the agent's id from the dashboard.

```bash
cargo build --release -p agentum-pdp --bin agentum-pdp

AGENTUM_URL=http://localhost:7071 \
AGENTUM_AGENT_ID=<agent-uuid> \
AGENTUM_OPERATOR_EMAIL=you@example.com \
AGENTUM_OPERATOR_SECRET=<AGENTUM_OPERATOR_SECRET_HEX from .env> \
PDP_LISTEN=unix:///tmp/agentum-pdp.sock \
PDP_PROXY_LISTEN=127.0.0.1:7081 \
./target/release/agentum-pdp
```

Point the agent at the proxy. Its provider API key stays where it is:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:7081/proxy/openai/v1")
```

The segment after `/proxy/` names the provider: `openai`, `anthropic`, `deepseek`, `cohere`, `gemini` or `mistral`. Map anything else with `PDP_PROXY_UPSTREAM_<NAME>`. The proxy only binds to loopback, and the decision API listens on a Unix socket unless you opt into TCP.

</details>

<details>
<summary><strong>A whole Linux machine, with the endpoint engine</strong></summary>

<br>

Create an endpoint project in the dashboard, copy its enrolment token, and run the installer Central serves:

```bash
curl -fsSL https://<your-central>/engine/install.sh | sudo sh -s -- --token '<enrolment-token>'
```

The daemon redirects outbound TLS to a loopback proxy using eBPF and netfilter, and adds a local CA to the machine's trust store so the proxy can read LLM traffic. Tool calls in model responses are checked against Cedar, prompts are scanned for sensitive data, and process-exec rules can warn on or kill matching programs.

Requires x86_64 or aarch64, kernel 5.10 or later, and cgroup v2. Central serves engine bundles from `AGENTUM_ENGINE_DIST_DIR`; build one with [`scripts/build-shield-artifacts.sh`](scripts/build-shield-artifacts.sh).

</details>

<details>
<summary><strong>No engine at all, through Central's gateways</strong></summary>

<br>

Send agent traffic through the HTTPS forward proxy on `:7070`, or connect MCP clients to the MCP gateway on `:7072`. The [network proxy guide](https://docs.lupid.ai/guides/network-proxy/) walks through it.

</details>

## What Lupid isn't

- **It isn't an agent framework.** Keep the one you have. Lupid wraps around it.
- **It isn't a sandbox for code you don't trust.** The SDK runs inside your process, so code in that process can unpatch it. If you don't trust the agent's code, enforce from next to it or underneath it instead.
- **It isn't hosted.** You run Central, you own the data, and nothing phones home.
- **It isn't done.** Honest limits as of today:
  - Rust and TypeScript come first. The other SDKs under [`sdk/`](sdk) aren't maintained for this release; [`sdk/react`](sdk/react) ships one embeddable component for capability toggles.
  - The endpoint engine is Linux only. No macOS or Windows enforcement yet.
  - The engine proxy has no built-in AWS Bedrock upstream, because Bedrock requests are signed for their original host. The SDK handles Bedrock directly.
  - Audit is append-only, not eternal. The bundled ClickHouse schema expires events after 365 days, and the free tier is defined with a 30-day window. Set retention to match your obligations.

## About the name

You'll see `agentum` everywhere in the code: the crates, the binaries, `agentum.yaml`, every `AGENTUM_*` variable. That was the working name. Lupid is the same project with a better one. The CLI answers to both `agentum` and `lupid`.

## Go deeper

- **[docs.lupid.ai](https://docs.lupid.ai)**: [how it works](https://docs.lupid.ai/concepts/how-it-works/), [how a request flows](https://docs.lupid.ai/concepts/request-flow/), and the [security](https://docs.lupid.ai/concepts/security/), [observability](https://docs.lupid.ai/concepts/observability/) and [identity](https://docs.lupid.ai/concepts/iam/) layers.
- **[API reference](https://docs.lupid.ai/api/)**: every REST endpoint, with authentication, request and response shapes, and errors.
- **Reference**: the [CLI](https://docs.lupid.ai/reference/cli/), [environment variables](https://docs.lupid.ai/reference/environment/) and [DLP detectors](https://docs.lupid.ai/reference/dlp-detectors/).
- **In this repo**: the [architecture notes](docs/architecture) and the [decision records](docs/decisions), which explain why things are the way they are.

<details>
<summary><strong>Find your way around the repo</strong></summary>

<br>

| Path | What's in it |
| --- | --- |
| [`agentum-cli/`](agentum-cli) | The `agentum` binary: the server (`agentum start`) and the operator CLI |
| [`crates/`](crates) | The Rust workspace: API, gateways, policy engine, PDP, endpoint daemon, DLP, audit |
| [`sdk/typescript/`](sdk/typescript) | `@lupid/agentum-sdk` |
| [`frontend/`](frontend) | The Next.js dashboard |
| [`migrations/`](migrations) | Forward-only Postgres migrations |
| [`policies/`](policies) | Example Cedar policies and templates |
| [`pii-patterns/`](pii-patterns) | The DLP pattern pack shared by Rust and TypeScript |
| [`deploy/helm/agentum/`](deploy/helm/agentum) | Helm chart for Central |
| [`docs/`](docs) | Architecture notes, decision records, API docs |

</details>

<details>
<summary><strong>Build and test from source</strong></summary>

<br>

You need a recent stable Rust toolchain, Node.js 20 or later, and Docker.

```bash
make data-up      # Postgres, ClickHouse, Redis and ScyllaDB in Docker
make build        # release build of the agentum binary
make test-unit    # Rust unit tests
make clippy       # lint, warnings are errors
make fmt          # format

(cd sdk/typescript && npm ci && npm test)
(cd frontend && npm ci && npm test)
```

`agentum start` runs the API, the gateway and the MCP gateway in one process; `agentum serve` runs the API alone. Both read `agentum.yaml` and `AGENTUM__*` environment variables. See [`agentum.example.yaml`](agentum.example.yaml) and [`.env.example`](.env.example).

</details>

## Contributing

Bug reports, fixes and opinions about policy languages are all welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first; changes are tracked in [CHANGELOG.md](CHANGELOG.md).

Found a vulnerability? Please don't open a public issue. Use [GitHub private vulnerability reporting](https://github.com/LupidAI/lupidai/security/advisories/new) instead; [SECURITY.md](SECURITY.md) has the details.

Lupid is source-available under the [Lupid Personal and Internal Use License 1.0.0](LICENSE). You may use and modify it for personal use and for your company's internal business operations; you may not sell it, redistribute it, or offer it to others as a hosted or managed service. To do any of those, talk to us at [lupid.ai](https://www.lupid.ai) about a commercial licence.

The client SDKs in [`sdk/`](sdk/) and the wire-protocol crate in [`crates/agentum-shield-tunnel-protocol/`](crates/agentum-shield-tunnel-protocol/) stay under [Apache 2.0](sdk/LICENSE), so you can ship them inside your own applications. See also [NOTICE](NOTICE).

## Contributors

<table>
  <tr>
    <td align="center" width="140">
      <a href="https://github.com/0verc00ked">
        <img src="https://github.com/0verc00ked.png?size=160" width="80" alt="Nikhil Gopal S"><br>
        <sub><b>Nikhil Gopal S</b></sub>
      </a>
    </td>
    <td align="center" width="140">
      <a href="https://github.com/5P34R">
        <img src="https://github.com/5P34R.png?size=160" width="80" alt="Vishnu K"><br>
        <sub><b>Vishnu K</b></sub>
      </a>
    </td>
    <td align="center" width="140">
      <a href="https://github.com/akashsebastian333">
        <img src="https://github.com/akashsebastian333.png?size=160" width="80" alt="Akash Sebastian"><br>
        <sub><b>Akash Sebastian</b></sub>
      </a>
    </td>
  </tr>
</table>

Plus everyone in the [contributor graph](https://github.com/LupidAI/lupidai/graphs/contributors). Your name could be next.

<br>

<p align="center">
  <a href="https://docs.lupid.ai">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/logo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/logo.svg">
      <img src=".github/assets/logo.svg" alt="Lupid" width="40">
    </picture>
  </a>
</p>
