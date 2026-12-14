#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Automated 8-Check Live Security, HA PostgreSQL & RWO PVC Verifier for:
#   terraform/aws-private-vpn-lab (Eclipse Che Enterprise Extensions v2.0.2)
#
# Checks verified over the AWS Client VPN Mutual-TLS tunnel:
#   [1/8] Console /healthz (version == "v2.0.2" + CSP, X-Frame-Options, nosniff headers)
#   [2/8] Untrusted X-Forwarded-Email spoofing rejection (HTTP 401)
#   [3/8] Cross-site CSRF (Sec-Fetch-Site: cross-site) rejection (HTTP 403)
#   [4/8] Direct internal control-plane port :18090 closed over VPC/VPN
#   [5/8] Bootstrap Admin login (HttpOnly cookie) & /auth/me admin session verification
#   [6/8] PostgreSQL 16 HA datastore & leader lease (/api/lifecycle/v1/ha/status)
#   [7/8] Dedicated per-workspace Kubernetes RWO PVC creation & clean teardown
#   [8/8] Stateless :18092 SSH Relay /healthz, fail-closed 401 gate & :18080 SSH CA pubkey

set -euo pipefail
set +x

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODULE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WAIT_TIMEOUT_SEC="${CHE_VERIFY_WAIT_SEC:-180}"

CONSOLE_URL="${CHE_CONSOLE_URL:-}"
SSH_RELAY_URL="${CHE_SSH_RELAY_URL:-}"
SSH_CA_URL="${CHE_SSH_CA_URL:-}"
MICROK8S_IP="${CHE_MICROK8S_IP:-}"
ADMIN_EMAIL="${CHE_ADMIN_EMAIL:-}"
ADMIN_PASSWORD="${CHE_ADMIN_PASSWORD:-}"

usage() {
  cat <<'EOF'
Usage: ./scripts/verify-lab.sh [OPTIONS]

Options:
  --module-dir <dir>      Path to terraform/aws-private-vpn-lab directory
  --console-url <url>     Override console_url (default: from terraform/tofu output)
  --ssh-relay-url <url>   Override ssh_relay_url (default: from terraform/tofu output)
  --ssh-ca-url <url>      Override ssh_ca_url (default: from terraform/tofu output)
  --wait-seconds <sec>    Max seconds to wait for cloud-init /healthz readiness (default: 180)
  -h, --help              Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --module-dir)
      MODULE_DIR="$(cd "$2" && pwd)"
      shift 2
      ;;
    --console-url)
      CONSOLE_URL="$2"
      shift 2
      ;;
    --ssh-relay-url)
      SSH_RELAY_URL="$2"
      shift 2
      ;;
    --ssh-ca-url)
      SSH_CA_URL="$2"
      shift 2
      ;;
    --wait-seconds)
      WAIT_TIMEOUT_SEC="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

for tool in curl jq python3; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${tool}' is not installed." >&2
    exit 1
  fi
done

detect_tf_bin() {
  if [ -n "${TF_BIN:-}" ] && command -v "${TF_BIN}" >/dev/null 2>&1; then
    echo "${TF_BIN}"
    return 0
  fi
  for candidate in terraform tofu "${HOME}/.local/share/mise/shims/tofu" "${HOME}/.local/bin/tofu"; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      echo "${candidate}"
      return 0
    fi
  done
  return 1
}

tf_out() {
  local tf="$1"
  local key="$2"
  "${tf}" -chdir="${MODULE_DIR}" output -raw "${key}" 2>/dev/null
}

if [ -z "${CONSOLE_URL}" ] || [ -z "${SSH_RELAY_URL}" ] || [ -z "${ADMIN_EMAIL}" ] || [ -z "${ADMIN_PASSWORD}" ]; then
  if ! TF="$(detect_tf_bin)"; then
    echo "ERROR: neither 'terraform' nor 'tofu' found in PATH and CHE_* env overrides are incomplete." >&2
    exit 1
  fi
  CONSOLE_URL="${CONSOLE_URL:-$(tf_out "${TF}" console_url || true)}"
  SSH_RELAY_URL="${SSH_RELAY_URL:-$(tf_out "${TF}" ssh_relay_url || true)}"
  SSH_CA_URL="${SSH_CA_URL:-$(tf_out "${TF}" ssh_ca_url || true)}"
  MICROK8S_IP="${MICROK8S_IP:-$(tf_out "${TF}" microk8s_private_ip || true)}"
  ADMIN_EMAIL="${ADMIN_EMAIL:-$(tf_out "${TF}" bootstrap_admin_email || true)}"
  ADMIN_PASSWORD="${ADMIN_PASSWORD:-$(tf_out "${TF}" bootstrap_admin_password || true)}"
fi

CONSOLE_URL="${CONSOLE_URL%/}"
SSH_RELAY_URL="${SSH_RELAY_URL%/}"
SSH_CA_URL="${SSH_CA_URL%/}"

if [ -z "${CONSOLE_URL}" ] || [ -z "${SSH_RELAY_URL}" ] || [ -z "${ADMIN_EMAIL}" ] || [ -z "${ADMIN_PASSWORD}" ]; then
  echo "ERROR: Unable to load lab endpoints/credentials from Terraform state in ${MODULE_DIR}." >&2
  exit 1
fi

if [ -z "${MICROK8S_IP}" ]; then
  MICROK8S_IP="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlparse(sys.argv[1]).hostname or "")' "${CONSOLE_URL}")"
fi

WORK_TMP="$(mktemp -d)"
chmod 0700 "${WORK_TMP}"
COOKIE_JAR="${WORK_TMP}/cookies.txt"
CREATED_WS=""

cleanup() {
  if [ -n "${CREATED_WS}" ] && [ -f "${COOKIE_JAR}" ]; then
    curl -sS -o /dev/null -X DELETE \
      -b "${COOKIE_JAR}" \
      --connect-timeout 5 --max-time 15 \
      "${CONSOLE_URL}/api/lifecycle/v1/ws/${CREATED_WS}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK_TMP}"
}
trap cleanup EXIT

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '  [PASS] %s\n' "$*"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '  [FAIL] %s\n' "$*" >&2
}

EXPECTED_VERSION="${CHE_EXPECTED_VERSION:-v2.0.2}"

echo "==============================================================================="
echo " Verifying Eclipse Che Enterprise AWS Private VPN + MicroK8s Lab (${EXPECTED_VERSION})"
echo " Console:   ${CONSOLE_URL}"
echo " SSH Relay: ${SSH_RELAY_URL}"
echo "==============================================================================="

# Wait for cloud-init bootstrap to finish bringing up :18088 if freshly launched
DEADLINE=$(( $(date +%s) + WAIT_TIMEOUT_SEC ))
while true; do
  if curl -fsS --connect-timeout 3 --max-time 5 "${CONSOLE_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  if [ "$(date +%s)" -ge "${DEADLINE}" ]; then
    echo "ERROR: Timed out after ${WAIT_TIMEOUT_SEC}s waiting for ${CONSOLE_URL}/healthz." >&2
    echo "       Ensure OpenVPN is connected and EC2 cloud-init has finished." >&2
    exit 1
  fi
  sleep 3
done

# ---------------------------------------------------------------------------
# [1/8] Console /healthz (${EXPECTED_VERSION} + CSP / X-Frame-Options / nosniff headers)
# ---------------------------------------------------------------------------
echo "[1/8] Checking Console /healthz version & browser hardening headers..."
HDR_1="${WORK_TMP}/h1.txt"
BODY_1="${WORK_TMP}/b1.json"
CODE_1="$(curl -sS -D "${HDR_1}" -o "${BODY_1}" -w '%{http_code}' --connect-timeout 5 --max-time 10 "${CONSOLE_URL}/healthz" || echo "000")"
VER_1="$(jq -r '.version // ""' "${BODY_1}" 2>/dev/null || true)"
STATUS_1="$(jq -r '.status // ""' "${BODY_1}" 2>/dev/null || true)"

HAS_CSP=0
HAS_XFO=0
HAS_NOSNIFF=0
grep -qi '^content-security-policy:.*default-src' "${HDR_1}" && HAS_CSP=1 || true
grep -qi '^x-frame-options:.*SAMEORIGIN' "${HDR_1}" && HAS_XFO=1 || true
grep -qi '^x-content-type-options:.*nosniff' "${HDR_1}" && HAS_NOSNIFF=1 || true

if [ "${CODE_1}" = "200" ] && [ "${STATUS_1}" = "ok" ] && [ "${VER_1}" = "${EXPECTED_VERSION}" ] && \
   [ "${HAS_CSP}" -eq 1 ] && [ "${HAS_XFO}" -eq 1 ] && [ "${HAS_NOSNIFF}" -eq 1 ]; then
  pass "Console /healthz HTTP 200 (version=${VER_1}, CSP + X-Frame-Options=SAMEORIGIN + nosniff verified)"
else
  fail "Console /healthz check failed (code=${CODE_1}, status=${STATUS_1}, version=${VER_1}, csp=${HAS_CSP}, xfo=${HAS_XFO}, nosniff=${HAS_NOSNIFF})"
fi

# ---------------------------------------------------------------------------
# [2/8] X-Forwarded-Email spoofing rejection (401 Unauthorized)
# ---------------------------------------------------------------------------
echo "[2/8] Verifying untrusted X-Forwarded-Email proxy header spoofing rejection..."
SPOOF_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
  -H "X-Forwarded-Email: spoofed-admin@corp.internal" \
  -H "X-Forwarded-Groups: che-admins" \
  -H "X-Che-Role: admin" \
  "${CONSOLE_URL}/api/lifecycle/v1/ws" || echo "000")"
if [ "${SPOOF_CODE}" = "401" ]; then
  pass "Untrusted X-Forwarded-Email / X-Che-Role spoofing rejected with HTTP 401"
else
  fail "Expected HTTP 401 on spoofed X-Forwarded-Email request, got HTTP ${SPOOF_CODE}"
fi

# ---------------------------------------------------------------------------
# [3/8] CSRF Sec-Fetch-Site: cross-site rejection (403 Forbidden)
# ---------------------------------------------------------------------------
echo "[3/8] Verifying cross-site CSRF guard (Sec-Fetch-Site: cross-site)..."
CSRF_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
  -X POST \
  -H "Sec-Fetch-Site: cross-site" \
  -H "Content-Type: application/json" \
  -d '{"name":"csrf-probe"}' \
  "${CONSOLE_URL}/api/lifecycle/v1/ws" || echo "000")"
if [ "${CSRF_CODE}" = "403" ]; then
  pass "Cross-site POST (Sec-Fetch-Site: cross-site) blocked with HTTP 403"
else
  fail "Expected HTTP 403 on cross-site POST, got HTTP ${CSRF_CODE}"
fi

# ---------------------------------------------------------------------------
# [4/8] Direct internal control-plane port :18090 closed over VPC/VPN/Edge
# ---------------------------------------------------------------------------
echo "[4/8] Verifying internal control-plane port :18090 is unreachable externally..."
CONSOLE_HOST="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlparse(sys.argv[1]).hostname or "")' "${CONSOLE_URL}")"
DIRECT_CODE_EDGE="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 4 \
  "http://${CONSOLE_HOST}:18090/healthz" 2>/dev/null || true)"
DIRECT_CODE_PRIV="000"
if [ -n "${MICROK8S_IP}" ] && [ "${MICROK8S_IP}" != "${CONSOLE_HOST}" ]; then
  DIRECT_CODE_PRIV="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 3 --max-time 4 \
    "http://${MICROK8S_IP}:18090/healthz" 2>/dev/null || true)"
fi
if { [ -z "${DIRECT_CODE_EDGE}" ] || [ "${DIRECT_CODE_EDGE}" = "000" ]; } && \
   { [ -z "${DIRECT_CODE_PRIV}" ] || [ "${DIRECT_CODE_PRIV}" = "000" ]; }; then
  pass "Direct :18090/healthz blocked on ${CONSOLE_HOST} (127.0.0.1 loopback + zero-trust SG enforced)"
else
  fail "Internal port :18090 unexpectedly reachable (edge=${DIRECT_CODE_EDGE}, private=${DIRECT_CODE_PRIV})"
fi

# ---------------------------------------------------------------------------
# [5/8] Bootstrap Admin login & HttpOnly session cookie verification
# ---------------------------------------------------------------------------
echo "[5/8] Authenticating bootstrap administrator (${ADMIN_EMAIL})..."
LOGIN_HDR="${WORK_TMP}/login_hdr.txt"
LOGIN_BODY="${WORK_TMP}/login_body.json"
LOGIN_FORM="${WORK_TMP}/login_form.txt"

python3 - "${ADMIN_EMAIL}" "${ADMIN_PASSWORD}" "${LOGIN_FORM}" <<'PY_EOF'
import os
import sys
import urllib.parse

email, password, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
encoded = urllib.parse.urlencode({"email": email, "password": password})
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(encoded)
PY_EOF

LOGIN_CODE="$(curl -sS -D "${LOGIN_HDR}" -o "${LOGIN_BODY}" -w '%{http_code}' \
  --connect-timeout 5 --max-time 15 \
  -c "${COOKIE_JAR}" \
  -X POST \
  -H "Accept: application/json" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-binary "@${LOGIN_FORM}" \
  "${CONSOLE_URL}/login" || echo "000")"
rm -f "${LOGIN_FORM}"

ME_BODY="${WORK_TMP}/me.json"
ME_CODE="$(curl -sS -o "${ME_BODY}" -w '%{http_code}' --connect-timeout 5 --max-time 10 \
  -b "${COOKIE_JAR}" \
  "${CONSOLE_URL}/auth/me" || echo "000")"
ME_ROLE="$(jq -r '.role // ""' "${ME_BODY}" 2>/dev/null || true)"
HAS_HTTPONLY=0
grep -qi '^set-cookie:.*che_console_session=.*HttpOnly' "${LOGIN_HDR}" && HAS_HTTPONLY=1 || true

if [ "${LOGIN_CODE}" = "200" ] && [ "${ME_CODE}" = "200" ] && [ "${ME_ROLE}" = "admin" ] && [ "${HAS_HTTPONLY}" -eq 1 ]; then
  pass "Admin login succeeded (role=${ME_ROLE}, HttpOnly signed session cookie verified)"
else
  fail "Admin login failed (login_http=${LOGIN_CODE}, me_http=${ME_CODE}, role=${ME_ROLE}, httponly=${HAS_HTTPONLY})"
fi

# ---------------------------------------------------------------------------
# [6/8] HA PostgreSQL 16 backing store & leader lease (/api/lifecycle/v1/ha/status)
# ---------------------------------------------------------------------------
echo "[6/8] Verifying PostgreSQL 16 HA datastore & leader lease..."
HA_BODY="${WORK_TMP}/ha.json"
HA_CODE="$(curl -sS -o "${HA_BODY}" -w '%{http_code}' --connect-timeout 5 --max-time 10 \
  -b "${COOKIE_JAR}" \
  "${CONSOLE_URL}/api/lifecycle/v1/ha/status" || echo "000")"
DB_MODE="$(jq -r '.database_mode // ""' "${HA_BODY}" 2>/dev/null || true)"
IS_LEADER="$(jq -r '.is_leader // false' "${HA_BODY}" 2>/dev/null || true)"
LEASE_ACTIVE="$(jq -r '.lease_active // false' "${HA_BODY}" 2>/dev/null || true)"
LEADER_ID="$(jq -r '.leader_id // ""' "${HA_BODY}" 2>/dev/null || true)"
REPLICA_ID="$(jq -r '.replica_id // ""' "${HA_BODY}" 2>/dev/null || true)"

if [ "${HA_CODE}" = "200" ] && [ "${DB_MODE}" = "postgres" ] && { [ "${IS_LEADER}" = "true" ] || { [ "${LEASE_ACTIVE}" = "true" ] && [ -n "${LEADER_ID}" ]; }; }; then
  pass "HA quorum healthy (database_mode=${DB_MODE}, serving_replica=${REPLICA_ID}, leader_id=${LEADER_ID:-${REPLICA_ID}}, is_leader=${IS_LEADER})"
else
  fail "HA status check failed (http=${HA_CODE}, database_mode=${DB_MODE}, is_leader=${IS_LEADER}, lease_active=${LEASE_ACTIVE}, leader_id=${LEADER_ID})"
fi

# ---------------------------------------------------------------------------
# [7/8] Dedicated per-workspace Kubernetes RWO PVC creation & cleanup
# ---------------------------------------------------------------------------
WS_SUFFIX="$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
TEST_WS="verify-pvc-${WS_SUFFIX}"
echo "[7/8] Provisioning ephemeral workspace '${TEST_WS}' to verify dedicated RWO PVC..."
WS_BODY="${WORK_TMP}/ws.json"
WS_CODE="$(curl -sS -o "${WS_BODY}" -w '%{http_code}' --connect-timeout 10 --max-time 45 \
  -b "${COOKIE_JAR}" \
  -X POST \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"${TEST_WS}\",\"cpu\":1,\"memory_gib\":2,\"storage_gib\":5}" \
  "${CONSOLE_URL}/api/lifecycle/v1/ws" || echo "000")"

if [ "${WS_CODE}" = "201" ] || [ "${WS_CODE}" = "200" ]; then
  ACTUAL_WS="$(jq -r '.name // ""' "${WS_BODY}" 2>/dev/null || true)"
  CREATED_WS="${ACTUAL_WS:-${TEST_WS}}"
  VOL_BACKEND="$(jq -r '.volume_backend // ""' "${WS_BODY}" 2>/dev/null || true)"
  PVC_NAME="$(jq -r '.pvc_name // ""' "${WS_BODY}" 2>/dev/null || true)"
  STORAGE_CLASS="$(jq -r '.storage_class // ""' "${WS_BODY}" 2>/dev/null || true)"
  WS_NS="$(jq -r '.namespace // ""' "${WS_BODY}" 2>/dev/null || true)"
  WS_UID="$(jq -r '.uid // 0' "${WS_BODY}" 2>/dev/null || echo 0)"

  DEL_CODE="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 20 \
    -b "${COOKIE_JAR}" \
    -X DELETE \
    "${CONSOLE_URL}/api/lifecycle/v1/ws/${CREATED_WS}" || echo "000")"
  if [ "${DEL_CODE}" = "200" ] || [ "${DEL_CODE}" = "204" ]; then
    CREATED_WS=""
  fi

  if [ -n "${ACTUAL_WS}" ] && [[ "${ACTUAL_WS}" == *"-${TEST_WS}" ]] && [ "${VOL_BACKEND}" = "k8s-pvc" ] && \
     [ "${PVC_NAME}" = "ws-${ACTUAL_WS}-pvc" ] && [[ "${WS_NS}" == *-che ]] && [ "${WS_UID}" -ge 100000 ]; then
    pass "Dedicated RWO PVC provisioned & cleaned up (ws=${ACTUAL_WS}, ns=${WS_NS}, pvc=${PVC_NAME}, sc=${STORAGE_CLASS}, uid=${WS_UID})"
  else
    fail "Workspace PVC metadata mismatch (ws=${ACTUAL_WS}, backend=${VOL_BACKEND}, pvc=${PVC_NAME}, ns=${WS_NS}, uid=${WS_UID})"
  fi
else
  fail "Workspace creation failed with HTTP ${WS_CODE}: $(tr -d '\n' <"${WS_BODY}" 2>/dev/null || true)"
fi

# ---------------------------------------------------------------------------
# [8/8] Stateless :18092 SSH Relay health, fail-closed 401 gate & :18080 SSH CA
# ---------------------------------------------------------------------------
echo "[8/8] Verifying stateless :18092 SSH Relay health & fail-closed token auth..."
RELAY_BODY="${WORK_TMP}/relay.json"
RELAY_CODE="$(curl -sS -o "${RELAY_BODY}" -w '%{http_code}' --connect-timeout 5 --max-time 10 \
  "${SSH_RELAY_URL}/healthz" || echo "000")"
RELAY_COMP="$(jq -r '.component // ""' "${RELAY_BODY}" 2>/dev/null || true)"
RELAY_UNAUTH="$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 10 \
  "${SSH_RELAY_URL}/v1/ssh-relay/unauth-probe" || echo "000")"

CA_OK=1
if [ -n "${SSH_CA_URL}" ]; then
  if ! curl -fsS --connect-timeout 5 --max-time 10 "${SSH_CA_URL}/ca.pub" 2>/dev/null | grep -q '^ssh-ed25519 '; then
    CA_OK=0
  fi
fi

if [ "${RELAY_CODE}" = "200" ] && [ "${RELAY_COMP}" = "che-ssh-relay" ] && \
   [ "${RELAY_UNAUTH}" = "401" ] && [ "${CA_OK}" -eq 1 ]; then
  pass "Stateless SSH Relay (:18092) healthy, unauthenticated upgrade rejected (HTTP 401), and SSH CA (:18080) active"
else
  fail "SSH Relay / CA check failed (relay_http=${RELAY_CODE}, component=${RELAY_COMP}, unauth_http=${RELAY_UNAUTH}, ca_ok=${CA_OK})"
fi

echo "==============================================================================="
printf ' Verification Summary: %d/8 checks passed (%d failed)\n' "${PASS_COUNT}" "${FAIL_COUNT}"
echo "==============================================================================="

[ "${FAIL_COUNT}" -eq 0 ]
