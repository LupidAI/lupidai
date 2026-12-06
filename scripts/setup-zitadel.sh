#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────────
# Agentum Zitadel Setup Script
#
# Creates all required Zitadel resources for the Agentum dashboard:
#   1. Project "agentum-dashboard" with 4 roles (superadmin/admin/operator/viewer)
#   2. OIDC web app with localhost redirect URIs
#   3. Assigns the bootstrap admin user to the superadmin project role
#
# Usage:
#   ZITADEL_PAT=<token> bash scripts/setup-zitadel.sh
#   ZITADEL_PAT=<token> ZITADEL_URL=http://localhost:8080 bash scripts/setup-zitadel.sh
#
# Output: Prints ZITADEL_PROJECT_ID, ZITADEL_CLIENT_ID, ZITADEL_CLIENT_SECRET
# ──────────────────────────────────────────────────────────────────────────────
set -euo pipefail

ZITADEL_URL="${ZITADEL_URL:-http://localhost:8080}"
PAT="${ZITADEL_PAT:?ZITADEL_PAT environment variable is required}"

# ── Helpers ───────────────────────────────────────────────────────────────────
mgmt() {
  local path="$1"
  shift
  curl -sf \
    -H "Authorization: Bearer ${PAT}" \
    -H "Content-Type: application/json" \
    "${ZITADEL_URL}/management/v1/${path}" \
    "$@"
}

echo ""
echo "══════════════════════════════════════════════════"
echo "  Agentum Zitadel Setup — ${ZITADEL_URL}"
echo "══════════════════════════════════════════════════"
echo ""

# ── Step 1: Verify connectivity ───────────────────────────────────────────────
echo "▸ [1/6] Verifying Zitadel connectivity..."
IAM_RESP=$(curl -sf -H "Authorization: Bearer ${PAT}" "${ZITADEL_URL}/management/v1/iam")
ORG_ID=$(echo "$IAM_RESP" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('iamProjectId','') or d.get('defaultOrgId',''))" 2>/dev/null || echo "")
echo "    ✓ Connected to Zitadel"

# ── Step 2: Create project ─────────────────────────────────────────────────────
echo "▸ [2/6] Creating project 'agentum-dashboard'..."
PROJECT_RESP=$(mgmt "projects" -X POST -d '{
  "name": "agentum-dashboard",
  "projectRoleAssertion": true,
  "projectRoleCheck": false,
  "hasProjectCheck": false,
  "privateLabelingSetting": "PRIVATE_LABELING_SETTING_UNSPECIFIED"
}')
PROJECT_ID=$(echo "$PROJECT_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
echo "    ✓ Project ID: ${PROJECT_ID}"

# ── Step 3: Create roles ──────────────────────────────────────────────────────
echo "▸ [3/6] Creating roles (superadmin, admin, operator, viewer)..."
for ROLE in superadmin admin operator viewer; do
  ROLE_RESP=$(mgmt "projects/${PROJECT_ID}/roles" -X POST -d "{
    \"roleKey\": \"${ROLE}\",
    \"displayName\": \"${ROLE}\",
    \"group\": \"agentum\"
  }" || echo '{"error":"already_exists"}')
  if echo "$ROLE_RESP" | grep -q "already_exists\|AlreadyExists"; then
    echo "    ↷ Role '${ROLE}' already exists — skipping"
  else
    echo "    ✓ Created role: ${ROLE}"
  fi
done

# ── Step 4: Create OIDC application ──────────────────────────────────────────
echo "▸ [4/6] Creating OIDC application 'agentum-dashboard-app'..."
APP_RESP=$(mgmt "projects/${PROJECT_ID}/apps/oidc" -X POST -d '{
  "name": "agentum-dashboard-app",
  "redirectUris": [
    "http://localhost:3000/api/auth/callback/zitadel"
  ],
  "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
  "grantTypes": ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE", "OIDC_GRANT_TYPE_REFRESH_TOKEN"],
  "appType": "OIDC_APP_TYPE_WEB",
  "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC",
  "postLogoutRedirectUris": ["http://localhost:3000/login"],
  "version": "OIDC_VERSION_1_0",
  "devMode": true,
  "accessTokenType": "OIDC_TOKEN_TYPE_JWT",
  "accessTokenRoleAssertion": true,
  "idTokenRoleAssertion": true,
  "idTokenUserinfoAssertion": true,
  "clockSkew": "0s",
  "additionalOrigins": [],
  "skipNativeAppSuccessPage": false
}')
CLIENT_ID=$(echo "$APP_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['clientId'])")
CLIENT_SECRET=$(echo "$APP_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['clientSecret'])")
echo "    ✓ Client ID: ${CLIENT_ID}"
echo "    ✓ Client Secret: [set]"

# ── Step 5: Get admin user ID, create user grant and set metadata ─────────────
echo "▸ [5/6] Assigning admin@agentum.local to superadmin role..."
USER_RESP=$(mgmt "users/_search" -X POST -d '{
  "pageSize": 1,
  "queries": [
    {
      "loginNameQuery": {
        "loginName": "admin@agentum.local",
        "method": "TEXT_QUERY_METHOD_EQUALS"
      }
    }
  ]
}')
ADMIN_USER_ID=$(echo "$USER_RESP" | python3 -c "import sys,json; r=json.load(sys.stdin); print(r['result'][0]['id'])" 2>/dev/null || echo "")

if [ -z "$ADMIN_USER_ID" ]; then
  echo "    ✗ Could not find admin@agentum.local — role assignment skipped"
else
  echo "    ✓ Admin user ID: ${ADMIN_USER_ID}"

  # Create user grant (assigns application role — appears in OIDC token as project role claim).
  # NOTE: /projects/{id}/members is for PROJECT management rights (PROJECT_OWNER etc), NOT
  # application roles. User grants (/users/{id}/grants) are the correct mechanism here.
  GRANT_RESP=$(mgmt "users/${ADMIN_USER_ID}/grants" -X POST -d "{
    \"projectId\": \"${PROJECT_ID}\",
    \"roleKeys\": [\"superadmin\"]
  }")
  GRANT_ID=$(echo "$GRANT_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin).get('userGrantId',''))" 2>/dev/null || echo "")
  echo "    ✓ User grant created: ${GRANT_ID}"

  # Set Agentum metadata so credentials (password) login resolves the correct role.
  # fetchGrantMap() in lib/zitadel.ts reads agentum_role metadata (not user grants directly,
  # because the /usergrants/_search endpoint is broken in Zitadel v2.57.0).
  SYSTEM_TENANT="00000000-0000-0000-0000-000000000001"
  ROLE_B64=$(echo -n "superadmin" | base64)
  TENANT_B64=$(echo -n "${SYSTEM_TENANT}" | base64)
  mgmt "users/${ADMIN_USER_ID}/metadata/agentum_role" -X POST -d "{\"value\": \"${ROLE_B64}\"}" > /dev/null
  mgmt "users/${ADMIN_USER_ID}/metadata/agentum_tenant_id" -X POST -d "{\"value\": \"${TENANT_B64}\"}" > /dev/null
  if [ -n "${GRANT_ID}" ]; then
    GRANT_ID_B64=$(echo -n "${GRANT_ID}" | base64)
    mgmt "users/${ADMIN_USER_ID}/metadata/agentum_grant_id" -X POST -d "{\"value\": \"${GRANT_ID_B64}\"}" > /dev/null
  fi
  echo "    ✓ Metadata set (agentum_role=superadmin, agentum_tenant_id, agentum_grant_id)"
  echo "    ✓ admin@agentum.local is ready — login: admin@agentum.local / \${ZITADEL_ADMIN_PASSWORD}"
fi

# ── Step 6: Print summary ─────────────────────────────────────────────────────
echo ""
echo "▸ [6/6] Setup complete! Add these to frontend/.env.local and docker-compose.yml:"
echo ""
echo "══════════════════════════════════════════════════"
echo "  ZITADEL_ISSUER=http://localhost:8080"
echo "  ZITADEL_PROJECT_ID=${PROJECT_ID}"
echo "  ZITADEL_CLIENT_ID=${CLIENT_ID}"
echo "  ZITADEL_CLIENT_SECRET=${CLIENT_SECRET}"
echo "  ZITADEL_SERVICE_ACCOUNT_TOKEN=${PAT}"
echo "══════════════════════════════════════════════════"
echo ""

# Machine-readable output for scripts (grep for SETUP_RESULT)
echo "SETUP_RESULT project_id=${PROJECT_ID} client_id=${CLIENT_ID} client_secret=${CLIENT_SECRET}"
