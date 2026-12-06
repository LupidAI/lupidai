# Security Policy

Lupid (codebase name: Agentum) is governance infrastructure for AI agents. It
sits on the request path of systems that hold credentials, customer data and
policy decisions, so we would rather hear about a weakness from you than from
an incident.

This document covers the code in this repository. It does not cover any hosted
service, and it does not cover deployments operated by third parties.

---

## Supported Versions

| Version line | Status |
|---|---|
| **2.0.x** | Supported — security fixes land here |
| `main` | Development branch; fixes land here first, no stability guarantee |
| < 2.0 | **Not supported.** No backports. Upgrade to 2.0.x |

The workspace version is `2.0.0` (root `Cargo.toml`, `frontend/package.json`,
`sdk/typescript/package.json`). There is a single supported line and no LTS
line. If you are running anything older than 2.0, the first step of any
security response will be asking you to upgrade.

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue, discussion or pull request for a
security problem.** A public report starts a clock we cannot control.

### Preferred channel — GitHub Private Vulnerability Reporting

**GitHub Private Vulnerability Reporting is the preferred channel** and the one
we monitor. It creates a private draft advisory visible only to the
maintainers, keeps the whole exchange in one place, and gives us the machinery
to issue a CVE and a published advisory at the end.

→ **[Report a vulnerability](../../security/advisories/new)**

If that link does not work for you (for example because you cannot see the
Security tab on a private repository), use the secondary channel below, or open
a normal issue that says only *"I would like to report a security issue,
please enable private reporting for me"* — with no technical detail in it.

### No email channel

The project doesn't run a security mailbox. GitHub Private Vulnerability
Reporting is the only channel, and it's the one the maintainers watch.

### What to include

The more of this you can give us, the faster we can act:

- **Type of issue** — authentication bypass, authorization bypass, SSRF,
  injection, privilege escalation, cryptographic weakness, secret exposure.
- **Component and plane** — central API/gateway, PDP sidecar, R22 LLM reverse
  proxy, endpoint shield/shield-proxy, TypeScript SDK, frontend console.
- **Version or commit** you tested, and how you deployed it.
- **A minimal, reliable reproduction** — the smallest set of steps that shows
  the behaviour.
- **Impact** — what an attacker gains, and what they need to start with.
- **Any suggested fix**, if you have one.

Please test only against your own deployment. Do not test against anyone
else's instance, and do not access, modify or retain data that is not yours.

---

## What to Expect

We are a small maintainer team. There is no 24/7 security rotation, and we
would rather publish targets we can actually hit than impressive ones we
cannot.

| Stage | Target |
|---|---|
| Acknowledgement that a human has read your report | **within 5 business days** |
| Initial severity assessment, and whether we can reproduce it | within 10 business days |
| Fix or documented mitigation for Critical/High | best effort, typically within 30 days of triage |
| Fix for Medium/Low | folded into the normal release cadence |
| Advisory published, credit given, CVE requested if warranted | at coordinated disclosure |

If you have not heard from us within 5 business days, please chase us — a
second message on the same advisory thread is welcome and is not a nuisance.

### Coordinated disclosure

- We ask for **90 days** from acknowledgement before public disclosure, and we
  will usually be much faster than that. If we need longer, we will say so and
  explain why rather than going quiet.
- We will tell you before we publish, and share the draft advisory with you.
- We will credit you by whatever name or handle you choose, or keep you
  anonymous — your call, and we will ask rather than assume.
- If a vulnerability is already being exploited, or is already public, the
  timeline collapses and we will move as fast as we can.
- **Safe harbour.** We will not pursue or support legal action against anyone
  who acts in good faith under this policy: testing only their own deployment,
  avoiding privacy violations and service degradation, and giving us a
  reasonable chance to fix the issue before going public.
- There is **no bug bounty**. We cannot pay. We can credit you properly and
  respond seriously.

---

## Scope

### In scope

- Authentication and authorization bypass — JWT handling, operator HMAC, the
  Cedar policy engine, RBAC role checks.
- **Policy-enforcement bypass**: getting a governed agent's LLM, tool or MCP
  call through a plane that should have evaluated it, on a path that is
  documented as enforcing. (Read *Security model and known limitations* first —
  several paths are documented as *not* enforcing, and those are not bypasses.)
- Cross-tenant data access, or crossing a workspace/project boundary.
- Credential vault exposure — key handling, lease management, plaintext leakage
  into logs, audit rows or responses.
- Audit-integrity attacks: forging, reordering, silently truncating or
  unnoticeably deleting audit records, or defeating the signing/anchor chain.
- SSRF, request smuggling or TLS-interception weaknesses in the gateway,
  R22 proxy or shield-proxy.
- Injection (SQL or otherwise) and data exfiltration.
- Kill-switch, suspend or freeze bypass — continuing to operate after
  revocation.
- Secrets committed to this repository, or written to disk or logs at runtime.
- DLP/PII-masking failures that leak the sensitive value the control exists to
  redact.

### Out of scope

- Behaviour that is documented as a known limitation below. If you think a
  documented limitation is worse than we have described, that *is* in scope —
  report it and say so.
- Vulnerabilities in third-party dependencies with no Lupid-specific
  exploitation path. Report those upstream; see *Dependency vulnerabilities*
  for how we track them here.
- Volumetric denial of service, or DoS requiring resources comparable to the
  target.
- Missing hardening with no demonstrated impact — absent headers, weak TLS
  ciphers on a listener not meant to be public, version disclosure.
- Findings that only apply to demo, example, fixture or development-seed code
  that is not part of a production deployment. Note that development seed data
  is a hardening item for operators (see below), not a product vulnerability.
- Insecure operator configuration, including running with defaults we tell you
  to change, or exposing an internal listener to the internet.
- Social engineering of maintainers or users; physical attacks.
- Automated scanner output with no analysis attached.

---

## Security model and known limitations

We would rather be believed than impressive. This section states what the
design does *not* give you. Everything here is a deliberate design position or
a known gap, not a vulnerability report — but it is the context you need to
judge whether something you found is a real finding.

**Where this section and any other document in this repository disagree, this
section is authoritative.**

### Enforcement planes and their trust realms

Lupid enforces in more than one place, and the planes are not equally strong.
The strength of a plane is set by whose trust realm it runs in.

| Plane | Runs in | Trust realm | Boundary strength |
|---|---|---|---|
| SDK autopatch (`sdk/typescript/`) | The agent's own process | **The agent** | Not a security boundary — see below |
| Engine PDP sidecar + R22 LLM reverse proxy (`crates/agentum-pdp`) | A separate process beside the agent | Shared host / VPC | Real, but only as strong as the network controls that stop the agent reaching the LLM directly |
| Endpoint shield + shield-proxy (`crates/agentum-shield*`) | Privileged daemon outside the agent | The host operator | Strongest of the three; limited by the capture surface below |
| Central plane (`crates/agentum-api`, `crates/agentum-gateway`) | Operator-controlled infrastructure | **The operator** | The trust anchor for policy, identity and audit |

Background: [`docs/architecture/AGENTUM_ENGINE.md`](docs/architecture/AGENTUM_ENGINE.md),
[`docs/architecture/MITM_PIPELINE.md`](docs/architecture/MITM_PIPELINE.md),
[`docs/architecture/SDK_ENFORCEMENT_MODEL.md`](docs/architecture/SDK_ENFORCEMENT_MODEL.md).

### The SDK plane is not a security boundary

The TypeScript SDK enforces by patching LLM and MCP clients **inside the agent
process**. Anything running in that process — the agent's own code, a
dependency, a plugin, injected instructions that lead to code execution — can
unpatch it, call a lower-level transport, or simply not load it. It is a
control for cooperative agents and for visibility. It is not a containment
boundary against the code it lives inside, and it will never become one.

If your threat model includes a hostile or compromised agent process, you need
the PDP/R22 plane or the endpoint plane, plus network controls that make the
governed path the only reachable path.

### The cloud gateway inspects LLM traffic only

The cloud gateway's `CONNECT` handling recognises known LLM provider hosts and
intercepts those. **Everything else is a blind TCP tunnel: no TLS
interception, no body inspection, no policy evaluation, and no audit record is
written for the tunnelled traffic** (`crates/agentum-gateway/src/proxy.rs`,
the `blind_tunnel` path). Non-LLM egress through the gateway is relayed, not
governed. Treat gateway audit as a record of LLM traffic, not of all egress.

An earlier version of this file described a "TLS MITM gateway — full request
inspection". That was wrong and has been removed.

### Endpoint transparent capture is TCP/443 only

The shield daemon's transparent capture redirects **TCP destination port 443**
to the local proxy, and **drops UDP/443** to force QUIC-capable clients back to
TCP (`crates/agentum-shield/src/netfilter.rs`). Consequences to plan for:

- Traffic to any other TCP port is not captured by this rule.
- QUIC/HTTP-3 is denied, not inspected.
- Capture depends on the redirect rules being installed and surviving; if the
  ruleset is flushed by other host tooling, capture stops.
- A process with the privilege to change the host's packet filter is outside
  what this plane can contain.

### Fail-open versus fail-closed is not uniform

There is no single global posture. It is decided **per path** and documented at
each site in the source. Broadly:

- Authorization decisions default to **fail-closed** — deny on error.
- The audit write path is deliberately **fail-open**: a failing audit backend
  must not take the data plane down, so events can be lost rather than
  requests blocked. Audit completeness is therefore best-effort under backend
  failure.
- Several enrichment and cache layers are **fail-open by design** — for
  example unknown add-on state, and body filtering when a response uses a
  content encoding the filter cannot decode (it scans the raw bytes instead).

Before relying on "Lupid would have blocked that", read the comment at the
specific call site. If you find a path whose actual behaviour contradicts its
documented posture, that is a genuine finding — please report it.

### Tenant isolation is enforced in the application, not by the database

Tenant scoping is applied in query construction and in request middleware.
**There are no PostgreSQL row-level-security policies in this repository** —
`migrations/` contains no `ROW LEVEL SECURITY` or `CREATE POLICY` statements.
So the isolation guarantee is "every query we wrote scopes on tenant", not
"the database refuses to return another tenant's rows". A missing predicate in
new code is a real defect class rather than a theoretical one, which is why
cross-tenant access is explicitly in scope above.

An earlier version of this file claimed "row-level tenant isolation — every
query scoped to `tenant_id`". That overstated the guarantee and has been
corrected.

### The strongest audit-integrity controls are opt-in

The two controls that make the audit chain independently verifiable are **not
configured by default** and must be provisioned explicitly:

- **`AGENTUM_AUDIT_ANCHOR_KEY`** — the Ed25519 anchor seed that makes exported
  audit batches verifiable against a trust anchor held outside the database.
  Without it there is no sign-eligible anchor and verification degrades.
- **`AGENTUM_AUDIT_SIGNING_KEK`** — the key-encryption key protecting audit
  signing keys at rest. Without it (or the corresponding Vault reference)
  signing keys stay ephemeral and are re-minted on every restart, which breaks
  continuity of the chain across restarts.

Both surface startup warnings when absent, and both can be sourced from Vault
instead of the environment. **An audit trail that has never had these
configured should not be described as tamper-evident.** Also note that audit
retention is tier-bounded and low tiers auto-purge, so "tamper-evident" is
never the same as "retained indefinitely".

See [`docs/security/anti-tampering.md`](docs/security/anti-tampering.md) and
[`docs/security/audit.md`](docs/security/audit.md).

### Operator hardening checklist

These are your responsibility, not the product's:

1. **Remove or disable every bootstrap and seed account** before exposing a
   deployment. Development seed data exists in the migration history to make
   local bring-up possible; verify no seeded operator remains active, and that
   no documented default password is still valid.
2. **Set every secret explicitly.** Do not ship with example or default keys
   for operator HMAC, JWT signing, vault encryption, or the two audit keys
   above.
3. **Do not expose internal listeners** — the PDP sidecar, R22 proxy and
   internal API ports are not designed to face the internet.
4. **Make the governed path the only path.** Egress controls that stop an agent
   reaching an LLM provider directly are what turn the PDP/R22 plane from a
   convenience into a control.
5. **Provision TLS properly.** The endpoint local CA is a host-trust artefact;
   its private key must never leave the host or be committed anywhere.

### Cryptographic mechanisms

For reference, the primitives in use — these are accurate statements about
mechanism, not claims about coverage:

- **Ed25519** per-agent keypairs for asymmetric authentication.
- **AES-256-GCM** authenticated encryption for stored credentials.
- **HMAC-SHA256** with a bounded time window for operator API authentication.
- **Cedar** for authorization — a decidable policy language with an explicit
  default-deny.
- A **probabilistic filter** in front of JWT revocation checks, backed by an
  authoritative lookup.

Detail in [`docs/security/cryptography.md`](docs/security/cryptography.md) and
[`docs/security/authorization.md`](docs/security/authorization.md). Those
documents predate parts of the current architecture; where they conflict with
this file, this file wins.

---

## Dependency vulnerabilities

Rust dependencies are audited by `cargo audit` in CI
(`.github/workflows/ci.yml`, the `security-audit` job). Accepted exceptions live
in [`.cargo/audit.toml`](.cargo/audit.toml), and each one must record how the
crate enters the graph, why the vulnerable path is unreachable in this
workspace, and the remediation that removes the exception.

**A red `cargo audit` may be intentional.** Where a real fix exists but has not
yet been applied, we prefer a failing build over a suppression — see the
removal note for `RUSTSEC-2024-0363` in that file. Do not silence an advisory to
turn CI green.

If you find a suppression whose rationale is wrong about how this system
actually works, please report it. We have shipped at least one of those, and
a false rationale is worse than an open advisory.

---

## Acknowledgements

We are grateful to everyone who reports a problem privately and gives us time
to fix it. Significant findings are credited in the release notes and in the
published advisory, unless the reporter asks to stay anonymous.
