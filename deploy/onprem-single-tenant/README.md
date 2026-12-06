# lupid-onprem — single-tenant on-prem central console

Single-node k3s deployment package for the Lupid (Agentum) central console:
`agentum` (API + gateway + MCP), `frontend` (dashboard), `postgres`,
`clickhouse`, `redis`, and `zitadel` (OIDC) with a k8s-native setup Job. No
ScyllaDB — Scylla is write-only hot-path storage with no readers outside
`crates/agentum-scylla` (Task 1 made it optional), so this on-prem profile
runs without it.

Target: a single k3s/k3d node (tested against k3d on an Apple Silicon Mac;
designed to work unchanged on a real single-node on-prem k3s box). Every
workload is a single replica with a `ReadWriteOnce` PVC where persistence
matters — this chart does not attempt HA.

## Prerequisites

- `helm` v3+ (developed/verified with Helm v4) and `kubectl`.
- A k3s/k3d cluster with Traefik (k3s ships Traefik by default) or any
  ingress controller — only needed if you use `exposure.mode=ingress`
  (the default).
- Docker (or another OCI builder) to build the `agentum` and `frontend`
  images — **this chart does not publish or pull images from a registry**;
  build them locally and `k3d image import` them.

## 1. Build images

```bash
# From the repo root:
docker build -t lupid/agentum:onprem .

docker build -t lupid/frontend:onprem \
  --build-arg AGENTUM_API_INTERNAL_URL=http://<release>-agentum.<namespace>.svc.cluster.local:7071 \
  --build-arg NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL=http://<your-public-agentum-host>:7071 \
  -f frontend/Dockerfile frontend

# k3d:
k3d image import lupid/agentum:onprem lupid/frontend:onprem -c <cluster-name>
```

`values.yaml`'s `agentum.image`/`frontend.image` default to
`lupid/agentum:onprem` / `lupid/frontend:onprem` with `pullPolicy:
IfNotPresent`, so an image already present on the node (via `k3d image
import` or any other means) is used as-is without trying to pull from a
registry.

**`AGENTUM_API_INTERNAL_URL` is baked into the frontend image at build time**
(`frontend/Dockerfile`'s `next.config.ts` rewrite rules are compiled into
`routes-manifest.json`) — it must already be the in-cluster Service DNS name
this chart will create: `<release-fullname>-agentum.<namespace>.svc.cluster.local`
or just `<release-fullname>-agentum` from within the same namespace. The
chart cannot override this after the fact; rebuild the image if the release
name/namespace changes. `NEXT_PUBLIC_AGENTUM_PUBLIC_API_URL` is cosmetic (shown
in the dashboard's device/engine install commands) — set it to wherever
engines will actually reach the API from outside the cluster.

## 1a. Images (air-gapped install)

Every third-party image is pinned **by digest** in `values.yaml`
(`<tag>@sha256:…`). The digest is what the kubelet pulls and checks, so an
upstream retag can't change what runs. The tag part is informational. These
are the exact images the k3d proof ran (read from the cluster's
`status.containerStatuses[].imageID`):

| Component (values key) | Reference | Exact version |
| --- | --- | --- |
| `postgres.image` (also the wait-for initContainers) | `docker.io/library/postgres:16-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea` | PostgreSQL 16.15, Alpine 3.24 |
| `clickhouse.image` | `docker.io/clickhouse/clickhouse-server:26.8-alpine@sha256:f59b799bad379fd1b3b327d59d1db242330300f4cc6e670b63dd4177423f7df7` | ClickHouse 26.8.26.12 (26.8 LTS), Alpine 3.24 |
| `redis.image` | `docker.io/library/redis:7.2.16-alpine@sha256:29e8589c3f9ba699b5f7aa4b3c7733c58852a3626439e619aa0ee78de08c6ca0` | Redis 7.2.16, Alpine 3.21 |
| `zitadel.image` | `ghcr.io/zitadel/zitadel:v4.19.4@sha256:90a3045b80a2b5b395e1e770302076906af3a5911225af7c464b4f3bd00d0a1b` | Zitadel v4.19.4 (latest supported release line as of 2026-10; see "Security (2026-10, V3b)" below) |
| `zitadel.setup.image` | `docker.io/library/python:3.13.16-slim@sha256:70729b46c69b4f1e97c4822c1af3df53a1476cf5ddc6c087c0c10bc3a5678c2f` | Python 3.13.16 (slim, Debian 13.7) — also used by the frontend's `wait-for-zitadel-setup` initContainer (kubectl removed, V3b) |
| `agentum.image` | `lupid/agentum:onprem` | built from this repo (§1) |
| `frontend.image` | `lupid/frontend:onprem` | built from this repo (§1) |

**`zitadel.setup.kubectlImage` / `registry.k8s.io/kubectl` is GONE (V3b,
2026-10)** — it was only ever used by the frontend Deployment's
`wait-for-zitadel-setup` initContainer to run `kubectl wait
--for=condition=complete job/<name>`, a single GET-in-a-loop against the
Kubernetes API. Replaced with `files/wait-for-job.py` (stdlib `urllib` +
the in-cluster ServiceAccount token/CA), which runs on `zitadel.setup.image`
— the same image the zitadel-setup Job already uses, so dropping kubectl
removed a whole image from this chart's air-gapped list without adding one.

To move to a newer upstream release, change the tag **and** digest together,
re-run `helm lint`, and re-test.

### Security (2026-10, V3b)

Images were re-pinned 2026-10 against `trivy image --severity HIGH,CRITICAL
--ignore-unfixed --scanners vuln` (before → after; fixable findings only):

| Image | Before | After |
| --- | --- | --- |
| postgres (unchanged — already latest 16.x) | 25 (24 HIGH / 1 CRITICAL) | 25 (24 HIGH / 1 CRITICAL) |
| clickhouse (unchanged this pass) | — | 0 |
| redis (unchanged — already latest 7.2.x) | 2 (2 HIGH / 0 CRITICAL) | 2 (2 HIGH / 0 CRITICAL) |
| **zitadel (v2.71.19 → v4.19.4)** | 58 (54 HIGH / 4 CRITICAL) | **22 (21 HIGH / 1 CRITICAL) — mostly a Trivy false-positive artifact, see below** |
| python/setup (re-pinned to the freshest 3.13.16-slim build) | 4 (4 HIGH / 0 CRITICAL) | 4 (4 HIGH / 0 CRITICAL, unchanged — see below) |
| **kubectl — REMOVED entirely** | 23 (23 HIGH / 0 CRITICAL) | **gone** (image dropped from the chart) |

Residual findings and why they're not zero:

- **postgres / redis unchanged** — see prior passes; `postgres:16-alpine`
  and `redis:7.2.16-alpine` already resolve to the newest published build in
  their line, and the residual findings live in vendored binaries/libs only
  upstream can rebuild.
- **zitadel v4.19.4**: of the 22 total, **11 are confirmed Trivy false
  positives** (1 CRITICAL + 10 HIGH, all package `github.com/zitadel/zitadel`
  itself) — Zitadel's v4 release pipeline stamps a malformed Go
  pseudo-version into the binary's embedded build info
  (`v1.80.0-v2.20.0.20261001084427-101343ad87ae`, confirmed by extracting the
  binary and running `go version -m` on it; `zitadel --version` correctly
  reports `v4.19.4`). Trivy's Go-binary scanner can't prove that malformed
  string is newer than historical GHSA advisories filed against that module
  path (including, ironically, re-flagging CVE-2025-27507 — the LDAP IDOR
  this chart already carried the fix for since v2.71.19 — which v4.19.4
  obviously still has). Cross-checked against the v2.71.19 image, where
  Trivy DOES parse a clean `v2.71.19` mod version and correctly excludes that
  CVE — so this is specific to how v4's binary is built, not a Trivy
  regression or a reason to distrust Trivy generally. The remaining **11
  HIGH are real** (Go `stdlib`/`golang.org/x/net`, fixed only in Go
  1.25.13+/1.26.x) but need Zitadel to re-publish v4.19.4 against a newer Go
  toolchain — not fixable by picking a different tag ourselves. Net: this is
  as close to 0 CRITICAL / 0 fixable HIGH as achievable without an upstream
  rebuild.
- **python/setup stayed at 4 HIGH / 0 CRITICAL** even after re-pinning to the
  freshest `python:3.13.16-slim` build (same Python version, refreshed Debian
  base layer) — all 4 are inside pip's own vendored deps
  (`msgpack`/`setuptools`/`urllib3`), present in *every* current official
  Python image. **`distroless/python3-debian12` was evaluated as the
  pip-free alternative this task suggested, and rejected**: its `latest` tag
  is itself marked `deprecated-public-image-...` and was last rebuilt
  2026-04-10 — `trivy` reports **43 HIGH / 0 CRITICAL** against it, far worse
  than slim's 4. `python:3.13-alpine` was also checked (smaller base,
  hopefully fewer CVEs) and lands at the identical 4 HIGH, since Alpine's
  official Python image bundles the same pip. There is currently no
  officially-published Python image without pip baked in — `python:3.13.16-slim`
  with its 4 HIGH (all pip-vendored, none imported/exercised by
  `zitadel-setup.py` / `wait-for-job.py`, which are stdlib-only) is the
  practical floor right now.

#### Zitadel v4 upgrade — breaking changes handled

See `values.yaml`'s `zitadel.image` comment block for the full detail; summary:

- **First-run PAT bootstrap changed.** v2.x printed the machine-user PAT as
  a bare stdout line; v4 never prints it anywhere (verified empirically).
  It's now written to the file named by `ZITADEL_FIRSTINSTANCE_PATPATH` on
  Zitadel's own filesystem. Since this chart targets a single k3s/k3d node, a
  second Pod (the zitadel-setup Job) can safely mount the SAME
  `ReadWriteOnce` PVC read-only and read the file straight off it — see
  `templates/zitadel-deployment.yaml` / `templates/zitadel-setup-job.yaml`
  and `files/zitadel-setup.py`'s module docstring for the full PAT-source
  fallback chain (cached credentials Secret → shared-PVC file → Pod-log
  scrape [v2.x fallback only] → manual `ZITADEL_SETUP_PAT` override).
- **`fsGroup: 1000` is now required** on the zitadel Pod — without it, the
  non-root `zitadel` user (uid/gid 1000) gets "permission denied" writing
  the PAT file to a freshly-mounted PVC (root:root 0755 by default). Added
  to `zitadel-deployment.yaml`'s `securityContext`.
- **Management API v1 and the Session API (`/v2beta/sessions`)** — what
  `files/zitadel-setup.py` and the frontend's `lib/zitadel.ts` both use —
  are *deprecated* in v4 (several Organization-Objects-V1 gRPC methods were
  marked deprecated in the v4.0.0 release notes) but **not removed and still
  fully functional**: verified by running the real setup script end-to-end
  (fresh install + idempotent re-run) and the real password-login Session
  API flow against a live v4.19.4 container. **No frontend code changes were
  needed or made** — `ZITADEL_` env vars, OIDC client/redirect URIs, and the
  Credentials-provider password flow are all unchanged.
- **OIDC web keys are now mandatory** (replacing v2's legacy signing path —
  see [advisory A-10017](https://zitadel.com/docs/support/advisory/a10017)).
  Setup auto-generates them; no chart change needed. Practical effect: on a
  **direct** v2→v4 jump, every already-issued session/token becomes
  unverifiable the instant v4 starts (every signed-in operator is forced to
  re-login once) — acceptable for this pilot's scale, but tell the operator
  before they upgrade.
- **Login V2 is NOT opt-in on a fresh install** (correcting an earlier,
  wrong claim here). `cmd/defaults.yaml` ships
  `DefaultInstance.Features.LoginV2.Required: true`, so a brand-new v4
  instance redirects every OIDC sign-in to `/ui/v2/login` — a separate
  Next.js container this chart does not deploy — breaking the console's
  "Continue with Zitadel" flow with a 404. `zitadel-deployment.yaml` now
  pins `ZITADEL_DEFAULTINSTANCE_FEATURES_LOGINV2_REQUIRED=false` so the
  instance keeps serving the embedded Login V1 UI (`/ui/login/...`) instead.
  Verified against a disposable local v4.19.4 container: an OIDC authorize
  request now lands on `/ui/login/login?authRequestID=...` ("Welcome
  Back!", 200), not `/ui/v2/login`. This only governs instances created at
  bootstrap — an **in-place upgrade** of an already-existing instance is
  unaffected (its `Features` row is already set and ignores
  `DefaultInstance` env vars from then on).

#### In-place upgrade path (tested, no live cluster)

Verified end-to-end with postgres 16 + Zitadel in disposable Docker
containers, swapping only the zitadel image against the same running
Postgres database at each step (no `kubectl`/`helm install` against any
cluster):

1. **v2.71.19**, `start-from-init` — provisioned exactly like a real existing
   install (org/project/roles/OIDC app/admin user+grant via the OLD
   stdout-scraped PAT).
2. Image swap (same DB, same `start-from-init` args) → **v3.4.15** (the last
   v3.x release) — migrated cleanly.
3. Image swap (same DB) → **v4.19.4** — migrated cleanly.
4. **Result:** the PAT minted under v2.71.19 still authenticates against
   v4.19.4 with zero rotation; the `agentum-dashboard` project/roles/OIDC app
   created under v2.71.19 survive intact; the admin's password-login Session
   API flow keeps working. **an existing install's upgrade needs no manual re-bootstrap**,
   only a restart through both hops.

**A direct v2.71.19 → v4.19.4 jump (skipping v3.x) was also tested and
FAILS**: migration `64_change_push_position` errors with `type
eventstore.command2[] does not exist (SQLSTATE 42704)` — v4's migrations
assume a schema shape only an intermediate v3.x release creates. This
matches Zitadel's own guidance (separate "upgrade v2→v3" and "upgrade
v3→v4" docs exist; there is no single "v2→v4" doc) and the OIDC
signing-key advisory's "soak through an intermediate release" framing.
**Any real upgrade of this chart's Zitadel MUST go through a v3.x release
first** (v3.4.15, the last one, is what was verified here) — never straight
from v2.x to v4.x.

**Back up the Postgres `zitadel` database before upgrading:**

```bash
kubectl exec -n lupid deploy/<release>-postgres -- \
  pg_dump -U agentum -d zitadel -Fc > zitadel-pre-v4-upgrade.dump
# restore with: pg_restore -U agentum -d zitadel -c zitadel-pre-v4-upgrade.dump
```

#### Superseded: Zitadel v3/v4 (prior pass's open follow-up — done now, V3b)

A prior pass left the major-version Zitadel upgrade as an explicit
not-done follow-up, with a checklist of what to verify before attempting it
(Management API v1 / Session API compatibility, env var renames, frontend
OIDC usage, and the DB upgrade path). **V3b (2026-10) is that follow-up** —
every item on that checklist was individually verified (see "Zitadel v4
upgrade — breaking changes handled" and "In-place upgrade path" above) and
the chart now ships v4.19.4. Kept as a one-line pointer rather than deleted,
since the original checklist is still a reasonable template for the NEXT
major Zitadel upgrade whenever v5 ships.

An air-gapped node can't pull, so get the images onto it in one of two ways.

**Option A — registry mirror (recommended; digest references just work).**
Copy each image into an internal registry with its digest preserved (from a
connected machine; `skopeo copy --all` keeps the multi-arch index digest):

```bash
skopeo copy --all \
  docker://docker.io/library/postgres@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea \
  docker://registry.internal:5000/library/postgres:16-alpine
# …repeat for every row above, keeping the same repository path…
```

Then point k3s at the mirror with `/etc/rancher/k3s/registries.yaml` on the
node and restart k3s:

```yaml
mirrors:
  docker.io:
    endpoint: ["https://registry.internal:5000"]
  ghcr.io:
    endpoint: ["https://registry.internal:5000"]
  registry.k8s.io:
    endpoint: ["https://registry.internal:5000"]
# configs:  (TLS / auth for the mirror, if needed)
#   "registry.internal:5000":
#     tls: { ca_file: /etc/ssl/certs/internal-ca.pem }
```

**Option B — import tarballs with `k3s ctr images import`.** Export with
containerd so the digest is kept (`docker save` drops repo digests, and a
digest-pinned reference then won't match the imported image). On a
connected containerd host, for each third-party row:

```bash
REF=docker.io/library/postgres@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea
ctr -n k8s.io images pull --platform linux/amd64 "$REF"
ctr -n k8s.io images export --platform linux/amd64 postgres.tar "$REF"
```

Copy the tarballs to the node, then import and check them:

```bash
sudo k3s ctr images import postgres.tar      # repeat per tarball
# (or drop the tarballs in /var/lib/rancher/k3s/agent/images/ before k3s starts)
sudo k3s crictl images --digests | grep -E 'postgres|clickhouse|redis|zitadel|python'
```

The `--digests` column must show the pinned digests. The two Lupid images
carry no digest, so `docker save lupid/agentum:onprem | sudo k3s ctr images import -`
(and the same for `lupid/frontend:onprem`) is fine for them. If an import
tool in your environment can't preserve digests, override the affected tag
without the `@sha256:` part (for example `--set postgres.image.tag=16-alpine`)
and verify the image ID by hand instead.

## 2. Generate secrets

```bash
./deploy/onprem-single-tenant/scripts/gen-secrets.sh
#  -> deploy/onprem-single-tenant/secrets.generated.yaml (gitignored, mode 600)
```

This generates: `secrets.encryptionKeyHex` (64 hex), `secrets.capabilitySecretHex`
(64 hex), `secrets.operatorSecretHex` (exactly 64 hex — `proxy.ts` rejects
anything else), `secrets.serviceSecretHex` (64 hex), `postgres.password`,
`clickhouse.password`, `zitadel.masterkey` (32 hex), `zitadel.adminPassword`,
and `frontend.nextauthSecret`. **Never commit this file** — rerunning the
script refuses to overwrite an existing one (rotating secrets after the
cluster has already provisioned against them, e.g. Zitadel's
masterkey-encrypted rows, breaks the install).

## 3. Install

```bash
helm install lupid deploy/onprem-single-tenant \
  -f deploy/onprem-single-tenant/secrets.generated.yaml \
  -n lupid --create-namespace
```

Add `--set exposure.ingress.frontendHost=lupid.yourcompany.internal --set
exposure.ingress.agentumHost=agentum.yourcompany.internal` for a real
on-prem host (defaults are `lupid.local` / `agentum.lupid.local`, meant for
`/etc/hosts` + `kubectl get ingress` on a k3d test box). For NodePort instead
of Traefik ingress:

```bash
helm install lupid deploy/onprem-single-tenant \
  -f deploy/onprem-single-tenant/secrets.generated.yaml \
  --set exposure.mode=nodeport \
  --set zitadel.oidcRedirectBaseUrl=http://<node-ip>:30080 \
  -n lupid --create-namespace
```

(`zitadel.oidcRedirectBaseUrl` is required for `nodeport` mode — the
template fails loudly if it's missing, since the node's reachable IP isn't
knowable at template/render time.)

`helm upgrade` works the same way (same `-f` file) — the zitadel-setup Job
re-runs on every upgrade (it's a `post-install,post-upgrade` Helm hook with
`before-hook-creation` delete policy, since Jobs are immutable) and is
idempotent, same as the docker-compose script it's adapted from.

## 4. Bootstrap admin

Two independent admin paths, both wired up by this chart:

1. **Agentum-side bootstrap grant** — `agentum.bootstrapAdminEmail` (default:
   `zitadel.adminEmail`) auto-grants `TenantSuperAdmin` on the seeded system tenant
   (`00000000-0000-0000-0000-000000000001`) to that email at agentum boot
   (`first_admin_bootstrap.rs`). No effect until a human with that email
   actually exists in Zitadel and signs in once.
2. **Zitadel-side admin user** — `zitadel.adminEmail` (default
   `admin@agentum.local`) / `zitadel.adminPassword` (from gen-secrets.sh) is
   provisioned by the zitadel-setup Job with Agentum metadata
   (`agentum_role=superadmin`, `agentum_tenant_id=<system tenant>`) already
   attached, so it's a ready-made superadmin from first login.
   `agentum.bootstrapAdminEmail` defaults to `zitadel.adminEmail`, which ties
   the two together. Do not point it at a different email (for example the
   API-key minting identity). The bootstrap grant is written once, so a
   mismatched value leaves the console admin with no tenant grant: once that
   user is added to any workspace, the F-58 role clamp blocks its
   `superadmin` session ("operator_role_exceeds_grant"), and it can never
   approve the revisions an Admin-role API key queues.

### Single-operator self-approval (`agentum.governance.allowSelfApproveLowRiskShell`)

Default `"1"` in this chart. At agentum boot,
`AGENTUM_BOOTSTRAP_ALLOW_SELF_APPROVE_LOW_RISK_SHELL` SEEDS the tenant setting
`allow_self_approve_low_risk_shell` for the bootstrap tenant (system tenant, or
`AGENTUM_BOOTSTRAP_ADMIN_TENANT_ID`) — only while it is still unset (no row /
NULL) and only if that tenant exists. It never overrides an explicit value, so
an operator's later explicit OFF survives restarts and upgrades; empty leaves
everything alone. A seed logs at WARN and emits an audit event
(`tenant_setting_bootstrap`).

With it ON, the TenantOwner/TenantSuperAdmin console admin can approve their own
revision only when the server, at approve time and against the current live
policy, proves the change is nothing but ADDED plain `permit`s for effective-Low
shell sub-actions pinned to the revision's own agent (`principal ==
Agentum::Agent::"<agent>"`, e.g. one-click "Allow" of `journalctl`), or a
Medium→Low shell catalog override. The approving session must be full-strength
(effective role Owner/SuperAdmin, not an agent-scoped or read-only key), and the
apply re-checks that the live policy / override is unchanged since the
proposal. Anything else (removals, forbids, conditions, Medium/
High/hard-floor commands, `tool:bash:*`, a live policy edited since submit)
still waits for a second approver. Via the API the setting is an
enforcement-critical tenant setting, so changing it there always needs two
people; the Helm value is the deploy-time owner of it.

Mint the first API key (needed before anyone can use the CLI/SDK, since
minting new keys in-pod requires an already-authenticated session):

```bash
kubectl get secret -n lupid lupid-lupid-onprem-agentum \
  -o jsonpath='{.data.AGENTUM__OPERATOR_SECRET_HEX}' | base64 -d
# then, from a machine that can reach the API (port-forward or ingress):
AGENTUM_API_URL=http://localhost:7071 \
AGENTUM_OPERATOR_SECRET=<value above> \
./scripts/mint-admin-key.sh --email you@example.com --role admin
```

Full step-by-step (including the dashboard login flow) is also printed as
`helm install` NOTES — rerun with `helm get notes lupid -n lupid`.

## Sizing table (requests/limits, single replica each)

| Workload   | Memory request | Memory limit | CPU request | CPU limit | PVC   |
|------------|-----------------|---------------|--------------|-----------|-------|
| agentum    | 1Gi             | 4Gi           | 250m         | *(none)*  | 2Gi   |
| frontend   | 256Mi           | 1Gi           | 100m         | *(none)*  | —     |
| postgres   | 256Mi           | 1Gi           | 100m         | *(none)*  | 4Gi   |
| clickhouse | 1Gi             | 2Gi           | 250m         | *(none)*  | 8Gi   |
| redis      | 64Mi            | 384Mi         | 50m          | *(none)*  | —     |
| zitadel    | 256Mi           | 512Mi         | 100m         | *(none)*  | 1Gi   |

Memory requests/limits are the brief's "after cuts" sizing figures verbatim.
**CPU limits are omitted everywhere**, not only on `agentum` (the brief's one
explicit "no CPU limit" instance) — a single-node box shares one CPU pool,
and a hard per-container CPU limit on a small pilot box mostly produces
avoidable throttling rather than useful isolation. CPU *requests* are kept
modest so the scheduler still bin-packs sanely; tighten with
`--set <component>.resources.limits.cpu=...` if the real on-prem node needs
harder isolation between workloads. PVC sizes beyond the brief's explicit
2Gi (agentum) are this chart's own defaults — override with
`--set <component>.persistence.size=...`.

## ClickHouse config.d tuning

`clickhouse-configmap.yaml` mounts two files under
`/etc/clickhouse-server/config.d/`:

- `memory.xml` — `max_server_memory_usage_to_ram_ratio` (0.8) and
  `max_server_memory_usage` (≈1.6 GiB, `clickhouse.maxServerMemoryUsageBytes`)
  under the 2Gi hard pod limit.
- `system-log-ttl.xml` — `TTL ... INTERVAL 3 DAY` (`clickhouse.systemLogTtlDays`)
  on ClickHouse's own `query_log`/`trace_log`/`metric_log`/`part_log`/
  `asynchronous_metric_log` system tables, and `<text_log remove="1"/>`
  disables `system.text_log` entirely.

This is **orthogonal** to the agentum `audit_events` table (365-day TTL,
self-provisioned at agentum boot by `ClickHouseAuditStore::ensure_schema()` —
see `crates/agentum-audit/clickhouse_schema.sql` and
`crates/agentum-audit/src/store.rs`). No ClickHouse init SQL is mounted by
this chart; the audit schema is created at runtime, not by
`/docker-entrypoint-initdb.d/`.

## How the k8s-native Zitadel setup Job works

`docker-compose.yml`'s `zitadel-setup` service (~lines 465-500) mounts the
**Docker socket** read-only to scrape the Zitadel machine-user PAT out of
the container's stdout logs on first boot, then writes
`frontend/data/zitadel-credentials.json` for the frontend to read. Neither
mechanism has a direct Kubernetes equivalent, so:

- **PAT discovery**: `zitadel-setup-job.yaml` runs a Job
  (`files/zitadel-setup.py`, loaded into a ConfigMap by
  `zitadel-setup-configmap.yaml`) under a scoped ServiceAccount
  (`zitadel-setup-rbac.yaml`: namespace-`Role` with `get`/`list` on `pods`,
  `get` on `pods/log`, `get`/`patch` on exactly one named `Secret` — no
  `ClusterRole`, no cluster-wide access).
  **V3b (2026-10, Zitadel v4):** v4 no longer prints the first-run
  machine-user PAT to stdout at all (confirmed empirically — v2.x did, v4
  doesn't, at any log level), so the PRIMARY source is now a read-only mount
  of the zitadel Deployment's own PVC: Zitadel writes the PAT to the file
  named by `ZITADEL_FIRSTINSTANCE_PATPATH`
  (`zitadel-deployment.yaml`), and this Job mounts that SAME
  `ReadWriteOnce` PVC read-only (`zitadel-setup-job.yaml`'s `zitadel-data`
  volume) and reads it straight off disk — viable specifically because this
  chart targets a single k3s/k3d node, where a second Pod can still mount an
  already-bound RWO PVC as long as it lands on that same (only) node. The
  Kubernetes-API Pod-log scrape (`GET /api/v1/namespaces/<ns>/pods?labelSelector=...`
  + `GET .../pods/<pod>/log`) is kept as a defensive fallback only (useful if
  ever downgraded to v2.x), not the primary path anymore. See
  `files/zitadel-setup.py`'s module docstring for the full PAT-source order
  and `values.yaml`'s `zitadel.image` comment for how this was verified
  against a live v4.19.4 container. The one-time account-init-code flow (if
  the admin user is ever left in `USER_STATE_INITIAL`) still uses the
  Pod-log scrape — not expected to trigger in this chart's default config
  (admin password + email are pre-verified at FirstInstance bootstrap), and
  not re-verified against v4's log format since it's an inactive code path
  here.
- **Credentials storage**: instead of a bind-mounted JSON file, the script
  PATCHes a pre-declared, empty Kubernetes `Secret`
  (`zitadel-credentials-secret.yaml`) with `projectId`/`clientId`/
  `clientSecret`/`serviceAccountToken` via a Kubernetes API merge-patch. The
  frontend Deployment reads these directly as env vars via `secretKeyRef`
  (`optional: true`) — `frontend/instrumentation.ts` already treats
  pre-set env vars as taking precedence over its credentials-file fallback,
  so skipping the file is a no-op from the frontend's perspective.
  `helm.sh/resource-policy: keep` plus a `lookup`-based carry-forward in the
  Secret's own template stop `helm upgrade` from wiping what the Job wrote
  (see the comment in `templates/zitadel-credentials-secret.yaml`).
- **Ordering**: the Job is a `post-install,post-upgrade` Helm hook
  (`before-hook-creation` delete policy, since a Job's pod template is
  immutable — a fresh Job object is required on every `helm upgrade`, the
  idiomatic Helm pattern for a must-rerun Job). The frontend Deployment has
  an `initContainer` (`wait-for-zitadel-setup`, scoped `Role` via
  `frontend-rbac.yaml` to `get`/`list`/`watch` on exactly that one named
  `Job`, unchanged) that waits for the Job to complete before the main
  container starts — the k8s-native replacement for `depends_on:
  zitadel-setup: condition: service_completed_successfully`, which `kubectl
  apply` has no direct equivalent of. **V3b (2026-10):** this used to run
  `registry.k8s.io/kubectl wait --for=condition=complete job/<name>` (23
  HIGH fixable CVEs, and a whole extra image just to poll one Job); it's now
  `files/wait-for-job.py` — a stdlib-only Python script doing the same
  GET-in-a-loop against the Kubernetes API, running on `zitadel.setup.image`
  (the same image the zitadel-setup Job already uses). `kubectl` is gone
  from this chart entirely.
- Project/role/OIDC-app/admin-user/login-policy provisioning logic is
  otherwise **identical** to `scripts/docker-zitadel-setup.py` (same
  Zitadel Management API calls, same idempotency guarantees) — only the
  Docker-socket and local-file plumbing changed. Redirect URIs are
  parameterised from `zitadel.oidcRedirectBaseUrl` /
  `exposure.ingress.frontendHost` instead of hardcoded `localhost:3000`.

## Known limitations

- **The zitadel-setup Job's PAT bootstrap requires `zitadel.persistence.enabled:
  true` (the default) and a single-node cluster.** It mounts the zitadel
  Deployment's own PVC read-only to read the first-run PAT file
  (`ZITADEL_FIRSTINSTANCE_PATPATH` / `ZITADEL_PAT_FILE_PATH` — see "How the
  k8s-native Zitadel setup Job works"), which only works because a
  `ReadWriteOnce` PVC can be mounted by more than one Pod as long as they
  land on the SAME node — guaranteed on this chart's single-node target, NOT
  guaranteed (and not supported) on a multi-node cluster. If an operator sets
  `zitadel.persistence.enabled: false` (emptyDir instead of a PVC, which is
  per-Pod and cannot be shared), the Job falls back to the Pod-log scrape
  (which finds nothing on v4+) and then the manual `ZITADEL_SETUP_PAT`
  override — meaning a fresh install with persistence disabled needs that
  override set by hand; see `files/zitadel-setup.py`'s module docstring.
- **Zitadel's own login UI (SSO button) is not exposed outside the
  cluster by default** — only `agentum` and `frontend` get an
  Ingress/NodePort. `ZITADEL_ISSUER` defaults to `http://localhost:8080`
  (matching `zitadel.externalDomain`/`externalPort`), reachable only via
  `kubectl port-forward svc/<release>-zitadel 8080:8080`. This does **not**
  block login: the dashboard's **Credentials (password) provider** verifies
  against Zitadel server-side (`ZITADEL_INTERNAL_URL`, in-cluster only) and
  needs no browser-reachable Zitadel. Expose Zitadel via its own
  Ingress/NodePort (not wired up by this chart — straightforward to add,
  following the `ingress.yaml`/`*-service.yaml` pattern) if you need the SSO
  button to work from outside a port-forward.
- **No ClickHouse `ulimit -n` tuning** — `docker-compose.yml` raises
  ClickHouse's nofile ulimit to 262144; Kubernetes has no direct per-container
  ulimit field. Acceptable for this pilot's scale; revisit if ClickHouse logs
  "too many open files".
- **`/app/policies` PVC-mounts over the image's baked-in example `.cedar`
  files** (`policies/example.cedar`, `policies/endpoint-tool-deny-bash.cedar`
  at the repo root) on first boot, same as the base `deploy/helm/agentum`
  chart this one's agentum workload is modeled on — the default
  enforcement policy is Postgres-backed (ADR-0009), not file-backed, so this
  only affects operators who intended to seed the on-disk policy directory
  with example content; it's an empty, writable directory on first boot.
- **Postgres `/dev/shm` is 64Mi** (not `docker-compose.yml`'s 1Gi) to stay
  under the 1Gi container memory limit — fine for this workload's scale
  (single tenant, no parallel-query-heavy use), but raise
  `postgres.resources.limits.memory` and the `dshm` `emptyDir.sizeLimit` in
  `templates/postgres-deployment.yaml` together if you hit shared-memory
  errors under heavier load.
- **Redis has no PVC** (matches the brief's workload list) — a restart
  drops the JWT revocation blocklist, briefly re-admitting since-revoked
  tokens until they'd have naturally expired. Acceptable for a single-tenant
  pilot; Postgres/ClickHouse remain the systems of record.

## Fixes applied to `deploy/helm/agentum` (vendored/reused patterns)

This chart's `agentum` workload templates were authored fresh (not a
mechanical Helm chart dependency) but closely follow `deploy/helm/agentum`'s
Deployment/Service/PVC/Secret/ConfigMap shape. While reusing those patterns,
the following gaps in the base chart were fixed directly (so any other
consumer of that chart benefits too):

- `templates/secret.yaml` declared `secrets.serviceSecretHex` in
  `values.yaml` but never rendered it into the Secret object — fixed
  (rendered as `AGENTUM_SERVICE_SECRET_HEX` when set; optional, since the
  Rust binary itself treats it as optional).
- `templates/configmap.yaml` always rendered `AGENTUM__SCYLLA_NODES` /
  `AGENTUM__SCYLLA_KEYSPACE` even when `externalDatabases.scyllaNodes` was
  left empty, which (per Task 1) is NOT equivalent to omitting Scylla
  entirely at the config-parsing layer — now conditional on a non-empty
  value.
- `values.yaml`'s default `securityContext.runAsUser`/`podSecurityContext.fsGroup`
  was `65532`, but the actual shipped image (root `Dockerfile`: `useradd -u
  1000 -m agentum`) runs as uid/gid `1000` — every pod was one mismatch away
  from an unwritable `/app/policies`/`/app/certs` PVC mount. Fixed to `1000`.
  Added `extraEnv: []` so callers of this chart can inject arbitrary env vars
  without a template change.
- `templates/NOTES.txt` told operators to mint the first admin key via
  `agentum admin api-keys mint` inside the Pod — that CLI path needs an
  already-authenticated operator session, which doesn't exist yet on a fresh
  install. Fixed to point at the actual bootstrap path
  (`scripts/mint-admin-key.sh`, which signs its own HMAC header).

