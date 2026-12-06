#!/usr/bin/env python3
"""
docker-zitadel-setup.py

One-shot Docker service that idempotently configures Agentum's Zitadel project
and writes frontend/data/zitadel-credentials.json for the Next.js frontend to
read at startup — enabling fully zero-touch `docker compose up` deployments.

PAT bootstrap (tried in order):
  1. serviceAccountToken in /app/data/zitadel-credentials.json  → reuse (fast path)
  2. ZITADEL_SETUP_PAT env var                                   → use directly
  3. Docker Engine API: parse first-run PAT from Zitadel stdout  → use + persist
  4. Exit 1 with instructions

Environment variables:
  ZITADEL_URL             Zitadel base URL (default: http://zitadel:8080)
  ZITADEL_HOST            Host header override to match Zitadel's EXTERNALDOMAIN
                          (default: localhost:8080)
  ZITADEL_SETUP_PAT       Optional: supply PAT directly (skips Docker-log parsing)
  DOCKER_SOCKET           Unix socket path (default: /var/run/docker.sock)
  ZITADEL_CONTAINER       Zitadel container name (default: auto-detected by
                          com.docker.compose.service=zitadel label)
  DATA_DIR                Where to write zitadel-credentials.json (default: /app/data)
"""

import json
import os
import re
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
import urllib.parse
import base64

ZITADEL_URL   = os.environ.get("ZITADEL_URL",   "http://zitadel:8080").rstrip("/")
ZITADEL_HOST  = os.environ.get("ZITADEL_HOST",  "localhost:8080")
PAT_OVERRIDE  = os.environ.get("ZITADEL_SETUP_PAT", "")
DOCKER_SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
ZITADEL_CTR   = os.environ.get("ZITADEL_CONTAINER", "")   # auto-detected if empty
DATA_DIR      = os.environ.get("DATA_DIR", "/app/data")
# R98 — OIDC app redirect URIs (same env names as the on-prem chart's
# zitadel-setup.py). Defaults keep the docker-compose dev console URL.
REDIRECT_URI    = os.environ.get(
    "OIDC_REDIRECT_URI", "http://localhost:3000/api/auth/callback/zitadel")
POST_LOGOUT_URI = os.environ.get(
    "OIDC_POST_LOGOUT_REDIRECT_URI", "http://localhost:3000/login")

SYSTEM_TENANT = "00000000-0000-0000-0000-000000000001"
ADMIN_EMAIL   = "admin@agentum.local"
PROJECT_NAME  = "agentum-dashboard"
APP_NAME      = "agentum-dashboard-app"
CREDS_FILE    = os.path.join(DATA_DIR, "zitadel-credentials.json")

# Runtime state — set by verify_and_set_pat()
_active_pat: str = ""


def log(msg: str) -> None:
    print(f"[zitadel-setup] {msg}", flush=True)


# ── HTTP helpers ──────────────────────────────────────────────────────────────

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


# ── Docker Engine API ─────────────────────────────────────────────────────────

def _docker_api(path: str) -> bytes:
    """Call Docker Engine API via Unix socket. Returns raw response body."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    try:
        sock.connect(DOCKER_SOCKET)
        request = f"GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        sock.sendall(request.encode())
        raw = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            raw += chunk
        # Strip HTTP response headers
        sep = raw.find(b"\r\n\r\n")
        body = raw[sep + 4:] if sep != -1 else b""
        # Handle chunked transfer encoding (HTTP/1.1)
        if b"Transfer-Encoding: chunked" in raw[:sep + 4]:
            body = _decode_chunked(body)
        return body
    finally:
        sock.close()


def _decode_chunked(data: bytes) -> bytes:
    """Decode HTTP chunked transfer encoding."""
    out = b""
    pos = 0
    while pos < len(data):
        end = data.find(b"\r\n", pos)
        if end == -1:
            break
        try:
            chunk_size = int(data[pos:end], 16)
        except ValueError:
            break
        if chunk_size == 0:
            break
        pos = end + 2
        out += data[pos:pos + chunk_size]
        pos += chunk_size + 2  # skip trailing \r\n
    return out


def _decode_docker_log_stream(data: bytes) -> str:
    """Decode Docker's multiplexed log stream (8-byte frame header per entry)."""
    out: list[str] = []
    pos = 0
    while pos + 8 <= len(data):
        # header: [stream_type(1), pad(3), size(4 big-endian)]
        size = struct.unpack_from(">I", data, pos + 4)[0]
        pos += 8
        if pos + size > len(data):
            break
        out.append(data[pos:pos + size].decode("utf-8", errors="replace"))
        pos += size
    return "".join(out)


def find_zitadel_container() -> str:
    """Return container name for the Zitadel service (auto-detect via Docker API)."""
    try:
        body = _docker_api("/containers/json?all=1")
        containers = json.loads(body)
        for c in containers:
            labels = c.get("Labels", {})
            if labels.get("com.docker.compose.service") == "zitadel":
                names = c.get("Names", [])
                return names[0].lstrip("/") if names else c["Id"]
    except Exception as e:
        log(f"Warning: Docker container discovery failed: {e}")
    return ""


_PAT_RE = re.compile(r"^[A-Za-z0-9_\-]{60,}$")


def extract_pat_from_zitadel_logs(container: str) -> str:
    """
    Extract the machine-user PAT from Zitadel's startup stdout.

    On first-run (start-from-init), Zitadel prints the PAT as the very first
    non-structured line before the ASCII art banner. We detect it by matching
    a long base64url string (60+ chars, no spaces or timestamps).
    """
    if not container:
        return ""
    try:
        enc = urllib.parse.quote(container, safe="")
        raw = _docker_api(f"/containers/{enc}/logs?stdout=1&tail=all")
        logs = _decode_docker_log_stream(raw)
        for line in logs.splitlines():
            stripped = line.strip()
            if _PAT_RE.match(stripped):
                return stripped
    except Exception as e:
        log(f"Warning: Failed to read Zitadel logs: {e}")
    return ""


# ── PAT bootstrap ─────────────────────────────────────────────────────────────

def _try_pat(pat: str) -> bool:
    """Return True if pat passes a live verification against GET /management/v1/iam."""
    if not pat:
        return False
    try:
        _request("GET", "/management/v1/iam", token=pat)
        return True
    except RuntimeError:
        return False


def verify_and_set_pat() -> None:
    """
    Try PAT sources in order, verifying each against the live Zitadel.
    Sets global _active_pat on first passing source. Exits on all exhausted.

    Sources tried in order:
      1. serviceAccountToken in credentials file
      2. Docker logs (parse PAT from Zitadel stdout)
      3. ZITADEL_SETUP_PAT env var
    """
    global _active_pat

    # Source 1: credentials file
    log("Trying PAT from credentials file...")
    if os.path.exists(CREDS_FILE):
        try:
            creds = json.loads(open(CREDS_FILE).read())
            pat = creds.get("serviceAccountToken", "")
            if pat:
                if _try_pat(pat):
                    log("PAT verified — using credentials file")
                    _active_pat = pat
                    return
                else:
                    log("PAT from credentials file invalid (stale from previous instance?) — trying Docker logs")
        except Exception:
            pass

    # Source 2: Docker logs
    log("Trying PAT from Docker logs...")
    if os.path.exists(DOCKER_SOCKET):
        container = ZITADEL_CTR or find_zitadel_container()
        if container:
            log(f"Checking Zitadel container logs (container: {container})...")
            pat = extract_pat_from_zitadel_logs(container)
            if pat:
                if _try_pat(pat):
                    log("PAT verified — using Docker logs")
                    _active_pat = pat
                    return
                else:
                    log("PAT from Docker logs failed verification — trying next source")
            else:
                log("Warning: No PAT found in Zitadel logs (may be non-fresh deploy)")
        else:
            log("Warning: Could not find Zitadel container via Docker socket")
    else:
        log("Docker socket not mounted — skipping log extraction")

    # Source 3: PAT_OVERRIDE env var
    if PAT_OVERRIDE:
        log("Trying PAT from ZITADEL_SETUP_PAT env var...")
        if _try_pat(PAT_OVERRIDE):
            log("PAT verified — using ZITADEL_SETUP_PAT env var")
            _active_pat = PAT_OVERRIDE
            return
        else:
            log("PAT from ZITADEL_SETUP_PAT env var failed verification — trying next source")

    log("ERROR: No valid PAT found. All sources exhausted.")
    log("  A stale zitadel-credentials.json may exist from a previous Zitadel instance.")
    log("  This is now handled automatically — but if you see this error, try:")
    log("    docker compose down --volumes && docker compose up --build")
    sys.exit(1)


# ── Startup ───────────────────────────────────────────────────────────────────

def wait_for_zitadel(max_wait_seconds: int = 180) -> None:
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
                    # Brief pause — first-run PAT may still be flushing to logs.
                    time.sleep(2)
                    return
        except Exception:
            pass
        if attempt % 10 == 0:
            log(f"Still waiting... ({attempt} attempts)")
        time.sleep(3)
    log("ERROR: Zitadel did not become ready in time")
    sys.exit(1)


# ── Project ───────────────────────────────────────────────────────────────────

def get_or_create_project() -> str:
    try:
        result = mgmt("POST", "/management/v1/projects/_search", {
            "pageSize": 100,
            "queries": [{"nameQuery": {
                "name": PROJECT_NAME,
                "method": "TEXT_QUERY_METHOD_EQUALS",
            }}],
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


# ── Roles ─────────────────────────────────────────────────────────────────────

def ensure_roles(project_id: str) -> None:
    for role in ("superadmin", "admin", "operator", "viewer"):
        try:
            mgmt("POST", f"/management/v1/projects/{project_id}/roles", {
                "roleKey": role,
                "displayName": role,
                "group": "agentum",
            })
            log(f"  Created role: {role}")
        except RuntimeError as e:
            if "AlreadyExists" in str(e) or '"code":6' in str(e):
                log(f"  Role already exists: {role}")
            else:
                log(f"  Warning: role {role}: {e}")


# ── OIDC app ──────────────────────────────────────────────────────────────────

def desired_oidc_config() -> dict:
    """The OIDC app config this setup wants Zitadel to hold.

    Single source of truth for both the create body (POST .../apps/oidc) and
    the update body (PUT .../apps/{appId}/oidc_config), so a re-run after the
    console URL changed converges the existing app instead of leaving the
    first-run redirect URIs in place (R93 port, R98).
    """
    return {
        "redirectUris": [REDIRECT_URI],
        "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
        "grantTypes": [
            "OIDC_GRANT_TYPE_AUTHORIZATION_CODE",
            "OIDC_GRANT_TYPE_REFRESH_TOKEN",
        ],
        "appType": "OIDC_APP_TYPE_WEB",
        "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC",
        "postLogoutRedirectUris": [POST_LOGOUT_URI],
        "version": "OIDC_VERSION_1_0",
        "devMode": True,
        "accessTokenType": "OIDC_TOKEN_TYPE_JWT",
        "accessTokenRoleAssertion": True,
        "idTokenRoleAssertion": True,
        "idTokenUserinfoAssertion": True,
        "clockSkew": "0s",
    }


def sync_oidc_redirect_uris(project_id: str, app_id: str) -> None:
    """Converge an existing OIDC app's redirect URIs to the desired values.

    Idempotent: GETs the app, compares redirectUris / postLogoutRedirectUris
    (order-insensitive) with the desired config and PUTs the full oidc_config
    only when they differ. Desired values REPLACE the current ones — a stale
    host must stop being accepted once the console moves to a new base URL.
    """
    try:
        result = mgmt("GET", f"/management/v1/projects/{project_id}/apps/{app_id}")
    except RuntimeError as e:
        log(f"  Warning: could not read OIDC app {app_id} ({e}) — redirect URIs not verified")
        return
    current = result.get("app", {}).get("oidcConfig", {}) or {}
    desired = desired_oidc_config()

    changes = []
    for field in ("redirectUris", "postLogoutRedirectUris"):
        have = sorted(current.get(field, []) or [])
        want = sorted(desired[field])
        if have != want:
            changes.append(f"{field}: {have} -> {want}")
    if not changes:
        log("  OIDC redirect URIs already up to date")
        return

    body = dict(desired)
    # Not managed by this script — carry over anything an operator set by hand.
    if current.get("additionalOrigins"):
        body["additionalOrigins"] = current["additionalOrigins"]
    try:
        mgmt("PUT", f"/management/v1/projects/{project_id}/apps/{app_id}/oidc_config", body)
    except RuntimeError as e:
        if "No changes" in str(e) or '"code":9' in str(e):
            log("  OIDC config reported no changes")
            return
        # Fail loudly: a stale redirect URI makes every console login fail
        # with "redirect_uri is missing in the client configuration".
        raise
    for change in changes:
        log(f"  Updated OIDC app {change}")


def get_or_create_oidc_app(project_id: str) -> tuple[str, str]:
    try:
        result = mgmt("POST", f"/management/v1/projects/{project_id}/apps/_search", {
            "pageSize": 100,
            "queries": [{"nameQuery": {
                "name": APP_NAME,
                "method": "TEXT_QUERY_METHOD_EQUALS",
            }}],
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
        # Recover from credentials file — clientSecret only returned on creation
        if os.path.exists(CREDS_FILE):
            creds = json.loads(open(CREDS_FILE).read())
            cid = creds.get("clientId", "")
            csec = creds.get("clientSecret", "")
            if cid and csec:
                log("  Using cached clientId/clientSecret from credentials file")
                return cid, csec
        log("  Warning: OIDC app exists but no cached secret")
        return "", ""

    result = mgmt("POST", f"/management/v1/projects/{project_id}/apps/oidc", {
        "name": APP_NAME,
        **desired_oidc_config(),
    })
    cid = result["clientId"]
    csec = result["clientSecret"]
    log(f"  Created OIDC app — clientId: {cid}")
    return cid, csec


# ── Admin user ────────────────────────────────────────────────────────────────

def find_admin_user() -> str | None:
    result = mgmt("POST", "/management/v1/users/_search", {
        "pageSize": 1,
        "queries": [{"loginNameQuery": {
            "loginName": ADMIN_EMAIL,
            "method": "TEXT_QUERY_METHOD_EQUALS",
        }}],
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
    """
    If the user is in USER_STATE_INITIAL, resend the init code, parse it
    from Zitadel's stdout (which logs email-send attempts including the code),
    and complete the init flow via the v2beta Sessions API.

    This unblocks SSO login: USER_STATE_INITIAL causes Zitadel's UI to show
    "Activate User → enter code" instead of the password prompt.
    """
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

    # Step 1: Resend the init code so Zitadel emits it to stdout
    try:
        mgmt("POST", f"/management/v1/users/{user_id}/resend_init", {})
    except RuntimeError:
        pass  # Endpoint returns 404 on some Zitadel versions — fall through to log parsing

    # Step 2: Parse the latest init code from the Zitadel container logs
    code = ""
    if os.path.exists(DOCKER_SOCKET):
        container = ZITADEL_CTR or find_zitadel_container()
        if container:
            time.sleep(3)  # Give Zitadel time to write the code to logs
            try:
                enc = urllib.parse.quote(container, safe="")
                raw = _docker_api(f"/containers/{enc}/logs?stdout=1&tail=200")
                logs = _decode_docker_log_stream(raw)
                import re as _re
                # Zitadel logs the init code in its "missing translation" warning:
                # args="map[...Code:XXXXXX...]"
                for m in _re.finditer(r"Code:([A-Z0-9]{4,10})", logs):
                    code = m.group(1)  # take the last (most recent) match
            except Exception as e:
                log(f"  Warning: failed to read init code from logs: {e}")

    if not code:
        log("  Warning: could not extract init code from Zitadel logs — user remains unactivated")
        log("  You can activate manually: visit http://localhost:8080/ui/login, enter admin@agentum.local")
        log("  then click 'Resend Code' and enter the code shown in 'docker logs <zitadel-container>'")
        return

    log(f"  Init code: {code[:2]}**** (masked)")

    # Step 3: Create a session and add the init code check (v2beta API)
    try:
        result = _request("POST", "/v2beta/sessions", {
            "checks": {"user": {"loginName": ADMIN_EMAIL}}
        }, token=_active_pat)
        session_id = result["sessionId"]

        _request("PATCH", f"/v2beta/sessions/{session_id}", {
            "checks": {"initCode": {"code": code}}
        }, token=_active_pat)

        log("  Init code accepted — user activation triggered")
        time.sleep(2)

        # Verify state changed
        result2 = mgmt("GET", f"/management/v1/users/{user_id}")
        new_state = result2.get("user", {}).get("state", "")
        log(f"  User state after activation: {new_state}")

    except (RuntimeError, KeyError) as e:
        log(f"  Warning: session-based init activation failed: {e}")
        log("  User may still need manual activation via Zitadel UI")


def ensure_admin_password(user_id: str) -> None:
    """
    Defensively set the admin password via Management API with noChangeRequired=true.

    This clears any pending password-reset events (e.g. from accidental browser
    interaction with the Zitadel UI during testing) so that SSO login always
    works on the first try after a fresh deploy.
    """
    password = os.environ.get("ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD", "")
    if not password:
        log("  Warning: ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD not set — skipping password ensure")
        return
    try:
        mgmt("POST", f"/management/v1/users/{user_id}/password", {
            "password": password,
            "noChangeRequired": True,
        })
        log("  Admin password set (noChangeRequired=true) — any pending resets cleared")
    except RuntimeError as e:
        log(f"  Warning: could not set admin password: {e}")


def setup_admin_user(user_id: str, project_id: str) -> None:
    grant_id = ""
    try:
        result = mgmt("POST", f"/management/v1/users/{user_id}/grants", {
            "projectId": project_id,
            "roleKeys": ["superadmin"],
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


# ── Credentials file ──────────────────────────────────────────────────────────

def write_credentials(project_id: str, client_id: str, client_secret: str) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)

    existing: dict = {}
    if os.path.exists(CREDS_FILE):
        try:
            existing = json.loads(open(CREDS_FILE).read())
        except Exception:
            pass

    creds = {
        "projectId":           project_id or existing.get("projectId", ""),
        "clientId":            client_id or existing.get("clientId", ""),
        "clientSecret":        client_secret or existing.get("clientSecret", ""),
        "serviceAccountToken": _active_pat or existing.get("serviceAccountToken", ""),
    }

    with open(CREDS_FILE, "w") as f:
        json.dump(creds, f, indent=2)
        f.write("\n")

    log(f"Credentials written to {CREDS_FILE}")
    log(f"  projectId:           {creds['projectId']}")
    log(f"  clientId:            {creds['clientId']}")
    log(f"  clientSecret:        {'(set)' if creds['clientSecret'] else '(MISSING)'}")
    log(f"  serviceAccountToken: {'(set)' if creds['serviceAccountToken'] else '(MISSING)'}")


# ── Login policy ──────────────────────────────────────────────────────────────

def configure_login_policy() -> None:
    """
    Ensure the org login policy allows username/password authentication and
    does not force MFA or passwordless (passkey/code) flows.

    Without this, Zitadel's default policy may prompt for a verification code
    instead of a password during SSO login.
    """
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
        # Must be a positive duration. If 0 (Zitadel default when unset),
        # checkVerificationTimeMaxAge always returns false and the password
        # form silently re-renders even after a successful check.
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
            or policy.get("passwordlessType", "") not in (
                "PASSWORDLESS_TYPE_NOT_ALLOWED", "", None
            )
            or not policy.get("passwordCheckLifetime")
        )

        if not needs_update:
            log("Login policy already configured correctly — skipping")
            return

        log("Updating login policy to allow password auth, disable forced MFA/passkeys...")
        mgmt("PUT", "/management/v1/policies/login", desired)
        log("  Login policy updated OK")

    except RuntimeError as e:
        # If the org inherits from instance policy (no custom policy yet), create it
        if "NotFound" in str(e) or '"code":5' in str(e):
            log("No custom login policy found — creating org override...")
            try:
                mgmt("POST", "/management/v1/policies/login", desired)
                log("  Login policy created OK")
            except RuntimeError as e2:
                log(f"  Warning: could not create login policy: {e2}")
        else:
            log(f"  Warning: login policy update failed: {e}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    print("\n══════════════════════════════════════════════", flush=True)
    print("  Agentum Zitadel Auto-Setup", flush=True)
    print("══════════════════════════════════════════════\n", flush=True)

    wait_for_zitadel()
    verify_and_set_pat()

    log("Step 1/5: Ensuring project...")
    project_id = get_or_create_project()

    log("Step 2/5: Ensuring roles...")
    ensure_roles(project_id)

    log("Step 3/5: Ensuring OIDC app...")
    client_id, client_secret = get_or_create_oidc_app(project_id)

    log("Step 4/5: Setting up admin@agentum.local...")
    admin_user_id = find_admin_user()
    if admin_user_id:
        activate_user_if_initial(admin_user_id)
        ensure_admin_password(admin_user_id)
        setup_admin_user(admin_user_id, project_id)
    else:
        log("  Skipping (admin user not found)")

    log("Step 5/5: Configuring login policy...")
    configure_login_policy()

    write_credentials(project_id, client_id, client_secret)

    print("\n══════════════════════════════════════════════", flush=True)
    print("  Setup complete!", flush=True)
    print(f"  Project ID : {project_id}", flush=True)
    print(f"  Client ID  : {client_id or '(from cache)'}", flush=True)
    print("══════════════════════════════════════════════\n", flush=True)


if __name__ == "__main__":
    main()
