#!/usr/bin/env python3
"""
k8s-native Zitadel auto-setup Job for the lupid-onprem chart.

Adapted from scripts/docker-zitadel-setup.py (the docker-compose "zitadel-setup"
service). Same provisioning steps, same idempotency guarantees — but the
Docker-socket log-scraping + local JSON credentials file are replaced with
Kubernetes-native equivalents, because a k8s Job has neither:

  * Docker socket -> Kubernetes API (in-cluster ServiceAccount token) to read
    the Zitadel Pod's logs instead of a container's stdout via dockerd.
  * frontend/data/zitadel-credentials.json bind mount -> a Kubernetes Secret
    (PATCHed via the Kubernetes API), which the frontend Deployment consumes
    directly as env vars (secretKeyRef) — frontend/instrumentation.ts already
    treats pre-set env vars as taking precedence over the credentials-file
    fallback, so skipping the file entirely is a no-op from the frontend's
    perspective.

PAT bootstrap (tried in order):
  1. serviceAccountToken cached in the k8s Secret -> reuse (fast path)
  2. The ZITADEL_FIRSTINSTANCE_PATPATH file, read from the SAME PVC the
     zitadel Deployment writes it to (mounted read-only into this Job at
     ZITADEL_PAT_FILE_PATH) -> verify + use.
     2026-10 Zitadel v4 upgrade (V3b): v2.x printed the first-run machine-user
     PAT as a bare stdout line, which (3) below scraped from the Zitadel Pod's
     logs via the Kubernetes API. v4 no longer prints it at all — Zitadel now
     writes it to the file named by ZITADEL_FIRSTINSTANCE_PATPATH instead
     (see cmd/setup/steps.yaml upstream). Since this chart targets a single
     k3s/k3d node (see README), the zitadel PVC's ReadWriteOnce access mode
     still permits a second Pod on that SAME node to mount it — so this Job
     mounts the zitadel Deployment's own PVC read-only (see
     zitadel-setup-job.yaml) and reads the file straight off it instead of
     requiring a cross-pod `kubectl exec`/log scrape. The zitadel Deployment
     sets `securityContext.fsGroup: 1000` so the PVC is group-writable by the
     image's non-root `zitadel` (uid/gid 1000) user — verified empirically
     (see files/zitadel-setup.py commit notes) that the on-disk PAT file is
     world-readable (0644), so this Job does not need matching uid/gid to
     read it.
  3. Kubernetes API: parse first-run PAT from the Zitadel Pod's stdout logs
     (v2.x fallback only — kept in case of a downgrade; a v4+ Zitadel never
     prints a bare-line PAT, so this step is expected to find nothing there)
  4. ZITADEL_SETUP_PAT env var                     -> use directly
  5. Exit 1 with instructions

Required env (set by the Job template):
  NAMESPACE, ZITADEL_URL, ZITADEL_HOST, ZITADEL_POD_LABEL_SELECTOR,
  ZITADEL_ADMIN_EMAIL, ZITADEL_ADMIN_PASSWORD, AGENTUM_TENANT_ID,
  CREDS_SECRET_NAME, OIDC_REDIRECT_URI, OIDC_POST_LOGOUT_REDIRECT_URI,
  ZITADEL_PAT_FILE_PATH
Optional: ZITADEL_SETUP_PAT
"""

import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ZITADEL_URL = os.environ["ZITADEL_URL"].rstrip("/")
ZITADEL_HOST = os.environ["ZITADEL_HOST"]
POD_SELECTOR = os.environ["ZITADEL_POD_LABEL_SELECTOR"]
PAT_OVERRIDE = os.environ.get("ZITADEL_SETUP_PAT", "")
ADMIN_EMAIL = os.environ["ZITADEL_ADMIN_EMAIL"]
ADMIN_PASSWORD = os.environ.get("ZITADEL_ADMIN_PASSWORD", "")
SYSTEM_TENANT = os.environ["AGENTUM_TENANT_ID"]
CREDS_SECRET = os.environ["CREDS_SECRET_NAME"]
REDIRECT_URI = os.environ["OIDC_REDIRECT_URI"]
POST_LOGOUT_URI = os.environ["OIDC_POST_LOGOUT_REDIRECT_URI"]
# Path (inside THIS Job's container) to the read-only mount of the zitadel
# Deployment's own PVC, pointed at the same file ZITADEL_FIRSTINSTANCE_PATPATH
# names on the zitadel side. See the module docstring's PAT bootstrap note.
PAT_FILE_PATH = os.environ.get("ZITADEL_PAT_FILE_PATH", "")

PROJECT_NAME = "agentum-dashboard"
APP_NAME = "agentum-dashboard-app"

NAMESPACE_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"
CA_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
K8S_API = "https://kubernetes.default.svc"

_active_pat: str = ""


def log(msg: str) -> None:
    print(f"[zitadel-setup] {msg}", flush=True)


def _namespace() -> str:
    env_ns = os.environ.get("NAMESPACE", "")
    if env_ns:
        return env_ns
    with open(NAMESPACE_FILE, encoding="utf-8") as f:
        return f.read().strip()


_NS = _namespace()


# ── Zitadel HTTP helpers (unchanged from the docker-compose script) ─────────

def _request(method: str, path: str, body=None, token: str = "") -> dict:
    url = f"{ZITADEL_URL}{path}"
    data = json.dumps(body).encode() if body is not None else None
    headers: dict = {
        "Content-Type": "application/json",
        "Host": ZITADEL_HOST,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        body_text = e.read().decode()
        raise RuntimeError(f"HTTP {e.code} {method} {path}: {body_text}") from e


def mgmt(method: str, path: str, body=None) -> dict:
    return _request(method, path, body, token=_active_pat)


# ── Kubernetes API helpers (replace the Docker Engine API bits) ─────────────

def _k8s_ctx():
    with open(TOKEN_FILE, encoding="utf-8") as f:
        token = f.read().strip()
    ctx = ssl.create_default_context(cafile=CA_FILE)
    return token, ctx


def _k8s_request(method: str, path: str, body=None, raw: bool = False):
    token, ctx = _k8s_ctx()
    url = f"{K8S_API}{path}"
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        headers["Content-Type"] = (
            "application/merge-patch+json" if method == "PATCH" else "application/json"
        )
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
        raw_body = resp.read()
    if raw:
        return raw_body.decode("utf-8", errors="replace")
    return json.loads(raw_body) if raw_body else {}


def find_zitadel_pod() -> str:
    """Return the first Running Zitadel Pod name via the Kubernetes API."""
    try:
        qs = urllib.parse.urlencode({"labelSelector": POD_SELECTOR})
        result = _k8s_request("GET", f"/api/v1/namespaces/{_NS}/pods?{qs}")
        for item in result.get("items", []):
            if item.get("status", {}).get("phase") in ("Running", "Succeeded"):
                return item["metadata"]["name"]
        items = result.get("items", [])
        if items:
            return items[0]["metadata"]["name"]
    except Exception as e:
        log(f"Warning: Kubernetes Pod lookup failed: {e}")
    return ""


def read_zitadel_pod_logs(pod: str, tail_lines: int = 2000) -> str:
    if not pod:
        return ""
    try:
        qs = urllib.parse.urlencode(
            {"container": "zitadel", "tailLines": str(tail_lines)}
        )
        return _k8s_request(
            "GET", f"/api/v1/namespaces/{_NS}/pods/{pod}/log?{qs}", raw=True
        )
    except Exception as e:
        log(f"Warning: failed to read Zitadel Pod logs: {e}")
        return ""


_PAT_RE = re.compile(r"^[A-Za-z0-9_\-]{60,}$")


def extract_pat_from_logs(logs: str) -> str:
    """
    On first-run (start-from-init), Zitadel prints the machine-user PAT as the
    very first non-structured stdout line before the ASCII art banner —
    detected as a long base64url string (60+ chars, no spaces/timestamps).
    """
    for line in logs.splitlines():
        stripped = line.strip()
        if _PAT_RE.match(stripped):
            return stripped
    return ""


# ── Credentials Secret (replaces frontend/data/zitadel-credentials.json) ────

def read_creds_secret() -> dict:
    try:
        result = _k8s_request("GET", f"/api/v1/namespaces/{_NS}/secrets/{CREDS_SECRET}")
        data = result.get("data", {}) or {}
        return {k: base64.b64decode(v).decode("utf-8") for k, v in data.items()}
    except Exception as e:
        log(f"Warning: could not read Secret {CREDS_SECRET}: {e}")
        return {}


def write_creds_secret(fields: dict) -> None:
    """Merge-patch only the non-empty fields — a JSON merge patch leaves any
    key it doesn't mention untouched, so this naturally preserves whatever a
    previous run already cached (no manual 'fall back to existing' needed)."""
    data = {
        k: base64.b64encode(v.encode("utf-8")).decode("ascii")
        for k, v in fields.items()
        if v
    }
    if not data:
        return
    _k8s_request(
        "PATCH",
        f"/api/v1/namespaces/{_NS}/secrets/{CREDS_SECRET}",
        body={"data": data},
    )
    log(f"Credentials Secret {CREDS_SECRET} updated: {', '.join(sorted(data))}")


# ── PAT bootstrap ─────────────────────────────────────────────────────────────

def _try_pat(pat: str) -> bool:
    if not pat:
        return False
    try:
        _request("GET", "/management/v1/iam", token=pat)
        return True
    except RuntimeError:
        return False


def read_pat_file() -> str:
    """Read the first-run machine-user PAT off the shared zitadel PVC.

    Zitadel v4+ writes the FirstInstance machine user's PAT to the file named
    by ZITADEL_FIRSTINSTANCE_PATPATH on ITS OWN container filesystem (it no
    longer prints it to stdout — see the module docstring). This Job mounts
    that same PVC read-only at a path given by ZITADEL_PAT_FILE_PATH. Only
    written once (at first-instance bootstrap); a missing file is normal on
    every run after the very first (the fast-path cached Secret PAT wins by
    then), not an error.
    """
    if not PAT_FILE_PATH:
        return ""
    try:
        with open(PAT_FILE_PATH, encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""
    except OSError as e:
        log(f"Warning: could not read PAT file {PAT_FILE_PATH}: {e}")
        return ""


def verify_and_set_pat() -> None:
    global _active_pat

    log("Trying PAT from credentials Secret...")
    cached = read_creds_secret()
    pat = cached.get("serviceAccountToken", "")
    if pat and _try_pat(pat):
        log("PAT verified — using cached credentials Secret")
        _active_pat = pat
        return
    if pat:
        log("Cached PAT invalid (stale from a previous instance?) — trying the shared PVC PAT file")

    log(f"Trying PAT from the shared zitadel PVC ({PAT_FILE_PATH or '(unset)'})...")
    pat = read_pat_file()
    if pat and _try_pat(pat):
        log("PAT verified — using the shared PVC PAT file")
        _active_pat = pat
        return
    if pat:
        log("PAT from the shared PVC file failed verification — trying next source")
    else:
        log("Warning: no PAT file found on the shared PVC yet (may be a non-fresh deploy, or Zitadel hasn't finished its first-instance bootstrap)")

    log("Trying PAT from the Zitadel Pod's logs (v2.x fallback only)...")
    pod = find_zitadel_pod()
    if pod:
        log(f"Checking Zitadel Pod logs (pod: {pod})...")
        pat = extract_pat_from_logs(read_zitadel_pod_logs(pod))
        if pat and _try_pat(pat):
            log("PAT verified — using Pod logs")
            _active_pat = pat
            return
        if pat:
            log("PAT from Pod logs failed verification — trying next source")
        else:
            log("Warning: no PAT found in Zitadel Pod logs (expected on v4+ — it no longer prints one)")
    else:
        log("Warning: could not find a Running Zitadel Pod")

    if PAT_OVERRIDE:
        log("Trying PAT from ZITADEL_SETUP_PAT env var...")
        if _try_pat(PAT_OVERRIDE):
            log("PAT verified — using ZITADEL_SETUP_PAT env var")
            _active_pat = PAT_OVERRIDE
            return
        log("PAT from ZITADEL_SETUP_PAT env var failed verification — trying next source")

    log("ERROR: No valid PAT found. All sources exhausted.")
    log("  A stale credentials Secret may exist from a previous Zitadel instance.")
    log(f"  Try: kubectl delete secret {CREDS_SECRET} -n {_NS} and re-run the Job")
    sys.exit(1)


# ── Startup ───────────────────────────────────────────────────────────────────

def wait_for_zitadel(max_wait_seconds: int = 300) -> None:
    log(f"Waiting for Zitadel at {ZITADEL_URL} (up to {max_wait_seconds}s)...")
    deadline = time.time() + max_wait_seconds
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        try:
            req = urllib.request.Request(
                f"{ZITADEL_URL}/debug/healthz",
                headers={"Host": ZITADEL_HOST},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200:
                    log(f"Zitadel is ready (attempt {attempt})")
                    time.sleep(2)
                    return
        except Exception:
            pass
        if attempt % 10 == 0:
            log(f"Still waiting... ({attempt} attempts)")
        time.sleep(3)
    log("ERROR: Zitadel did not become ready in time")
    sys.exit(1)


# ── Project / roles / OIDC app / admin user (same Management API calls as the
# docker-compose script — only the redirect URIs and target email are
# parameterised via env instead of hardcoded localhost:3000 values) ──────────

def get_or_create_project() -> str:
    try:
        result = mgmt("POST", "/management/v1/projects/_search", {
            "pageSize": 100,
            "queries": [{"nameQuery": {"name": PROJECT_NAME, "method": "TEXT_QUERY_METHOD_EQUALS"}}],
        })
        existing = result.get("result", [])
        if existing:
            pid = existing[0]["id"]
            log(f"Project already exists: {pid}")
            return pid
    except RuntimeError as e:
        log(f"Warning: project search failed ({e}) — attempting to create")

    result = mgmt("POST", "/management/v1/projects", {
        "name": PROJECT_NAME,
        "projectRoleAssertion": True,
        "projectRoleCheck": False,
        "hasProjectCheck": False,
        "privateLabelingSetting": "PRIVATE_LABELING_SETTING_UNSPECIFIED",
    })
    pid = result["id"]
    log(f"Created project: {pid}")
    return pid


def ensure_roles(project_id: str) -> None:
    for role in ("superadmin", "admin", "operator", "viewer"):
        try:
            mgmt("POST", f"/management/v1/projects/{project_id}/roles", {
                "roleKey": role, "displayName": role, "group": "agentum",
            })
            log(f"  Created role: {role}")
        except RuntimeError as e:
            if "AlreadyExists" in str(e) or '"code":6' in str(e):
                log(f"  Role already exists: {role}")
            else:
                log(f"  Warning: role {role}: {e}")


def desired_oidc_config() -> dict:
    """The OIDC app config this chart wants Zitadel to hold.

    Single source of truth for both the create body (POST .../apps/oidc) and
    the update body (PUT .../apps/{appId}/oidc_config), so an upgrade that
    changes the frontend host converges the existing app instead of leaving
    the install-time redirect URIs in place (R93).
    """
    return {
        "redirectUris": [REDIRECT_URI],
        "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
        "grantTypes": ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"],
        "appType": "OIDC_APP_TYPE_WEB",
        "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC",
        "postLogoutRedirectUris": [POST_LOGOUT_URI],
        "version": "OIDC_VERSION_1_0",
        "devMode": True,
        # R<token-size-fix>: OIDC_TOKEN_TYPE_BEARER (opaque reference token),
        # NOT JWT. The dashboard (frontend/auth.ts) never decodes the Zitadel
        # access token — only the ID token is forwarded to the Rust backend
        # as X-Agentum-Oidc-Token (frontend/proxy.ts) and verified there. A
        # JWT-typed access token duplicates the full project-roles +
        # urn:zitadel:iam:user:metadata claim set (the latter grows with
        # every login via the user-action-log metadata key) INTO the access
        # token on top of the ID token already carrying it — on a live r4
        # instance this pushed the combined NextAuth session cookie past
        # Node's 16KB header limit (431 Request Header Fields Too Large) on
        # the OIDC callback. Bearer tokens are short opaque references;
        # switching eliminates one full duplicate copy of that claim set.
        "accessTokenType": "OIDC_TOKEN_TYPE_BEARER",
        "accessTokenRoleAssertion": True,
        "idTokenRoleAssertion": True,
        "idTokenUserinfoAssertion": True,
        "clockSkew": "0s",
    }


def sync_oidc_redirect_uris(project_id: str, app_id: str) -> None:
    """Converge an existing OIDC app's config to the desired values.

    Idempotent: GETs the app, compares every `desired_oidc_config()` field
    (order-insensitive for list fields) against the live config and PUTs the
    full oidc_config only when something differs. Desired values REPLACE the
    current ones — a stale install-time host (e.g. http://lupid.local) must
    stop being accepted once the operator moves the console to a new base
    URL, and a stale `accessTokenType` (e.g. an upgrade from a release that
    shipped JWT access tokens) must converge to Bearer without requiring a
    redirect-URI change to trigger the PUT.
    """
    try:
        result = mgmt("GET", f"/management/v1/projects/{project_id}/apps/{app_id}")
    except RuntimeError as e:
        log(f"  Warning: could not read OIDC app {app_id} ({e}) — config not verified")
        return
    current = result.get("app", {}).get("oidcConfig", {}) or {}
    desired = desired_oidc_config()

    changes = []
    for field, want in desired.items():
        have = current.get(field)
        if isinstance(want, list):
            if sorted(have or []) != sorted(want):
                changes.append(f"{field}: {have} -> {want}")
        elif have != want:
            changes.append(f"{field}: {have} -> {want}")
    if not changes:
        log("  OIDC app config already up to date")
        return

    body = dict(desired)
    # Not managed by this chart — carry over anything an operator set by hand.
    if current.get("additionalOrigins"):
        body["additionalOrigins"] = current["additionalOrigins"]
    try:
        mgmt("PUT", f"/management/v1/projects/{project_id}/apps/{app_id}/oidc_config", body)
    except RuntimeError as e:
        if "No changes" in str(e) or '"code":9' in str(e):
            log("  OIDC config reported no changes")
            return
        # Fail the Job: a stale redirect URI makes every console login fail
        # with "redirect_uri is missing in the client configuration".
        raise
    for change in changes:
        log(f"  Updated OIDC app {change}")


def get_or_create_oidc_app(project_id: str, cached: dict) -> tuple[str, str]:
    try:
        result = mgmt("POST", f"/management/v1/projects/{project_id}/apps/_search", {
            "pageSize": 100,
            "queries": [{"nameQuery": {"name": APP_NAME, "method": "TEXT_QUERY_METHOD_EQUALS"}}],
        })
        existing = result.get("result", [])
    except RuntimeError as e:
        log(f"Warning: app search failed ({e}) — attempting to create")
        existing = []

    if existing:
        app_id = existing[0].get("id", "")
        log(f"OIDC app already exists: {app_id or '?'}")
        if app_id:
            sync_oidc_redirect_uris(project_id, app_id)
        cid = cached.get("clientId", "")
        csec = cached.get("clientSecret", "")
        if cid and csec:
            log("  Using cached clientId/clientSecret from the credentials Secret")
            return cid, csec
        log("  Warning: OIDC app exists but no cached secret in the credentials Secret")
        return "", ""

    result = mgmt("POST", f"/management/v1/projects/{project_id}/apps/oidc", {
        "name": APP_NAME,
        **desired_oidc_config(),
    })
    cid = result["clientId"]
    csec = result["clientSecret"]
    log(f"  Created OIDC app — clientId: {cid}")
    return cid, csec


def find_admin_user() -> str | None:
    result = mgmt("POST", "/management/v1/users/_search", {
        "pageSize": 1,
        "queries": [{"loginNameQuery": {"loginName": ADMIN_EMAIL, "method": "TEXT_QUERY_METHOD_EQUALS"}}],
    })
    users = result.get("result", [])
    if not users:
        log(f"WARNING: admin user {ADMIN_EMAIL} not found")
        return None
    return users[0]["id"]


def set_metadata(user_id: str, key: str, value: str) -> None:
    encoded = base64.b64encode(value.encode()).decode()
    try:
        mgmt("POST", f"/management/v1/users/{user_id}/metadata/{key}", {"value": encoded})
    except RuntimeError as e:
        log(f"  Warning: setMetadata({key}): {e}")


def activate_user_if_initial(user_id: str) -> None:
    try:
        result = mgmt("GET", f"/management/v1/users/{user_id}")
        state = result.get("user", {}).get("state", "")
        if state != "USER_STATE_INITIAL":
            log(f"  User state is {state} — no activation needed")
            return
    except RuntimeError as e:
        log(f"  Warning: could not check user state: {e}")
        return

    log("  User is USER_STATE_INITIAL — completing init flow via v2beta sessions...")
    # Not expected to be reached in this chart's default config: the
    # FirstInstance human admin is created with PASSWORDCHANGEREQUIRED=false
    # and EMAIL_VERIFIED=true (zitadel-deployment.yaml), so it starts directly
    # in USER_STATE_ACTIVE, never USER_STATE_INITIAL. Kept as a defensive
    # fallback for any operator who overrides those values. NOTE (2026-10,
    # V3b Zitadel v4 upgrade): the init-code Pod-log scrape below was only
    # ever verified against v2.x's log format; v4 moved the first-run PAT off
    # stdout entirely (see module docstring) and was NOT verified to still
    # print "Code:XXXXXX" for init codes either — if this path is ever
    # exercised against v4+, treat a silent "could not extract init code"
    # warning as expected until someone confirms v4's resend_init log output.
    try:
        mgmt("POST", f"/management/v1/users/{user_id}/resend_init", {})
    except RuntimeError:
        pass

    code = ""
    pod = find_zitadel_pod()
    if pod:
        time.sleep(3)
        logs = read_zitadel_pod_logs(pod, tail_lines=200)
        for m in re.finditer(r"Code:([A-Z0-9]{4,10})", logs):
            code = m.group(1)

    if not code:
        log("  Warning: could not extract init code from Zitadel Pod logs — user remains unactivated")
        return

    log(f"  Init code: {code[:2]}**** (masked)")
    try:
        result = _request("POST", "/v2beta/sessions", {
            "checks": {"user": {"loginName": ADMIN_EMAIL}},
        }, token=_active_pat)
        session_id = result["sessionId"]
        _request("PATCH", f"/v2beta/sessions/{session_id}", {
            "checks": {"initCode": {"code": code}},
        }, token=_active_pat)
        log("  Init code accepted — user activation triggered")
        time.sleep(2)
        result2 = mgmt("GET", f"/management/v1/users/{user_id}")
        log(f"  User state after activation: {result2.get('user', {}).get('state', '')}")
    except (RuntimeError, KeyError) as e:
        log(f"  Warning: session-based init activation failed: {e}")


def ensure_admin_password(user_id: str) -> None:
    if not ADMIN_PASSWORD:
        log("  Warning: ZITADEL_ADMIN_PASSWORD not set — skipping password ensure")
        return
    try:
        mgmt("POST", f"/management/v1/users/{user_id}/password", {
            "password": ADMIN_PASSWORD, "noChangeRequired": True,
        })
        log("  Admin password set (noChangeRequired=true) — any pending resets cleared")
    except RuntimeError as e:
        log(f"  Warning: could not set admin password: {e}")


def setup_admin_user(user_id: str, project_id: str) -> None:
    grant_id = ""
    try:
        result = mgmt("POST", f"/management/v1/users/{user_id}/grants", {
            "projectId": project_id, "roleKeys": ["superadmin"],
        })
        grant_id = result.get("userGrantId", "")
        log(f"  Created user grant: {grant_id}")
    except RuntimeError as e:
        if "AlreadyExists" in str(e) or '"code":6' in str(e):
            log("  User grant already exists — skipping")
        else:
            log(f"  Warning: user grant error: {e}")

    set_metadata(user_id, "agentum_role", "superadmin")
    set_metadata(user_id, "agentum_tenant_id", SYSTEM_TENANT)
    if grant_id:
        set_metadata(user_id, "agentum_grant_id", grant_id)
    log("  Metadata set (agentum_role=superadmin, agentum_tenant_id, agentum_grant_id)")


def configure_login_policy() -> None:
    desired = {
        "allowUsernamePassword": True,
        "allowRegister": False,
        "allowExternalIdp": True,
        "forceMfa": False,
        "forceMfaLocalOnly": False,
        "passwordlessType": "PASSWORDLESS_TYPE_NOT_ALLOWED",
        "hidePasswordReset": False,
        "ignoreUnknownUsernames": False,
        "allowDomainDiscovery": False,
        "disableLoginWithEmail": False,
        "disableLoginWithPhone": True,
        "passwordCheckLifetime": "86400s",
        "externalLoginCheckLifetime": "86400s",
        "mfaInitSkipLifetime": "86400s",
        "secondFactorCheckLifetime": "86400s",
        "multiFactorCheckLifetime": "86400s",
    }
    try:
        current = mgmt("GET", "/management/v1/policies/login")
        policy = current.get("policy", {})
        needs_update = (
            not policy.get("allowUsernamePassword", False)
            or policy.get("forceMfa", False)
            or policy.get("forceMfaLocalOnly", False)
            or policy.get("passwordlessType", "") not in ("PASSWORDLESS_TYPE_NOT_ALLOWED", "", None)
            or not policy.get("passwordCheckLifetime")
        )
        if not needs_update:
            log("Login policy already configured correctly — skipping")
            return
        log("Updating login policy to allow password auth, disable forced MFA/passkeys...")
        mgmt("PUT", "/management/v1/policies/login", desired)
        log("  Login policy updated OK")
    except RuntimeError as e:
        if "NotFound" in str(e) or '"code":5' in str(e):
            log("No custom login policy found — creating org override...")
            try:
                mgmt("POST", "/management/v1/policies/login", desired)
                log("  Login policy created OK")
            except RuntimeError as e2:
                log(f"  Warning: could not create login policy: {e2}")
        else:
            log(f"  Warning: login policy update failed: {e}")


def main() -> None:
    print("\n══════════════════════════════════════════════", flush=True)
    print("  lupid-onprem: Zitadel k8s-native Auto-Setup", flush=True)
    print("══════════════════════════════════════════════\n", flush=True)

    wait_for_zitadel()
    verify_and_set_pat()
    cached = read_creds_secret()

    log("Step 1/5: Ensuring project...")
    project_id = get_or_create_project()

    log("Step 2/5: Ensuring roles...")
    ensure_roles(project_id)

    log("Step 3/5: Ensuring OIDC app...")
    client_id, client_secret = get_or_create_oidc_app(project_id, cached)

    log(f"Step 4/5: Setting up {ADMIN_EMAIL}...")
    admin_user_id = find_admin_user()
    if admin_user_id:
        activate_user_if_initial(admin_user_id)
        ensure_admin_password(admin_user_id)
        setup_admin_user(admin_user_id, project_id)
    else:
        log("  Skipping (admin user not found)")

    log("Step 5/5: Configuring login policy...")
    configure_login_policy()

    write_creds_secret({
        "projectId": project_id,
        "clientId": client_id,
        "clientSecret": client_secret,
        "serviceAccountToken": _active_pat,
    })

    print("\n══════════════════════════════════════════════", flush=True)
    print("  Setup complete!", flush=True)
    print(f"  Project ID : {project_id}", flush=True)
    print(f"  Client ID  : {client_id or '(from cache)'}", flush=True)
    print("══════════════════════════════════════════════\n", flush=True)


if __name__ == "__main__":
    main()
