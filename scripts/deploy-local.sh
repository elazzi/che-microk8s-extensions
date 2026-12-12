#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Deploys the full clean-room Eclipse Che extension stack LOCALLY with a
# local user and local persistent storage (zero Kubernetes/Docker required).
#
# Usage:
#   ./scripts/deploy-local.sh start
#   ./scripts/deploy-local.sh verify
#   ./scripts/deploy-local.sh status
#   ./scripts/deploy-local.sh stop

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEPLOY_DIR="${LOCAL_DEPLOY_DIR:-${REPO_ROOT}/../local-deploy}"
LOCAL_USER="${LOCAL_CHE_USER:-${USER:-dev}@localhost}"
WORKSPACE_NAME="${LOCAL_WORKSPACE_NAME:-local-dev}"

BIN_DIR="${REPO_ROOT}/bin"
PID_DIR="${DEPLOY_DIR}/pids"
LOG_DIR="${DEPLOY_DIR}/logs"
STORAGE_DIR="${DEPLOY_DIR}/storage"
WS_DIR="${STORAGE_DIR}/workspaces/${WORKSPACE_NAME}"
CA_DIR="${DEPLOY_DIR}/ca"
SSH_DIR="${DEPLOY_DIR}/ssh"
CFG_DIR="${DEPLOY_DIR}/config"

OIDC_PORT=18080
SSHCA_PORT=18081
LIFECYCLE_PORT=18090
PROXY_PORT=13128
WEBHOOK_PORT=18443
AGENT_SSH_PORT=2222
AGENT_HTTP_PORT=13333

wait_http() {
  local url="$1"
  for _ in $(seq 1 40); do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.15
  done
  echo "ERROR: timed out waiting for ${url}" >&2
  return 1
}

start_daemon() {
  local name="$1"
  shift
  nohup "$@" >"${LOG_DIR}/${name}.log" 2>&1 </dev/null &
  echo $! >"${PID_DIR}/${name}.pid"
}

stop_all() {
  if [ -d "${PID_DIR}" ]; then
    for pf in "${PID_DIR}"/*.pid; do
      [ -f "${pf}" ] || continue
      pid="$(cat "${pf}")"
      if kill -0 "${pid}" 2>/dev/null; then
        kill "${pid}" 2>/dev/null || true
      fi
      rm -f "${pf}"
    done
  fi
  echo "Stopped local Che extension stack."
}

start_all() {
  stop_all >/dev/null 2>&1 || true

  echo "=== [1/6] Building clean-room binaries offline ==="
  mkdir -p "${BIN_DIR}" "${PID_DIR}" "${LOG_DIR}" "${WS_DIR}/projects" "${CA_DIR}" "${SSH_DIR}" "${CFG_DIR}"
  chmod 700 "${CA_DIR}" "${SSH_DIR}"

  (
    cd "${REPO_ROOT}"
    GOPROXY=off make build >/dev/null
    GOPROXY=off CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN_DIR}/che-local-oidc" ./cmd/che-local-oidc
  )

  echo "=== [2/6] Writing local policy catalog & workspace storage at ${DEPLOY_DIR} ==="
  cat >"${CFG_DIR}/policy.yaml" <<EOF
requireCatalogTemplate: true
copilotProxyURL: "http://127.0.0.1:${PROXY_PORT}"
copilotEntraGroups:
  - "entra-group:local-copilot"
templates:
  local-dev-copilot:
    allowedEntraGroups:
      - "entra-group:local-devs"
    copilotPolicy: "group-required"
    parameters:
      JDK_VERSION:
        type: string
        options: ["21", "25"]
        default: "21"
  restricted-no-ai:
    allowedEntraGroups:
      - "entra-group:local-restricted"
    copilotPolicy: "denied"
EOF

  echo "=== [3/6] Starting local OIDC JWKS issuer, lifecycle/audit controller, policy webhook, Copilot proxy & SSH CA ==="
  start_daemon che-local-oidc \
    "${BIN_DIR}/che-local-oidc" \
    --addr "127.0.0.1:${OIDC_PORT}" \
    --issuer "http://127.0.0.1:${OIDC_PORT}/local-tenant/v2.0" \
    --audience "che-local-client" \
    --user "${LOCAL_USER}" \
    --groups "local-devs,local-copilot"
  wait_http "http://127.0.0.1:${OIDC_PORT}/healthz"

  STAMP_SECRET_FILE="${CFG_DIR}/stamp-secret"
  INTERNAL_TOKEN_FILE="${CFG_DIR}/internal-api-token"
  JWT_TOKEN_FILE="${CFG_DIR}/local-jwt"
  if [ ! -f "${STAMP_SECRET_FILE}" ]; then
    openssl rand -hex 32 >"${STAMP_SECRET_FILE}"
  fi
  if [ ! -f "${INTERNAL_TOKEN_FILE}" ]; then
    openssl rand -hex 32 >"${INTERNAL_TOKEN_FILE}"
  fi
  chmod 600 "${STAMP_SECRET_FILE}" "${INTERNAL_TOKEN_FILE}"
  export CHE_INTERNAL_API_TOKEN="$(cat "${INTERNAL_TOKEN_FILE}")"

  start_daemon che-lifecycle-controller \
    "${BIN_DIR}/che-lifecycle-controller" \
    --addr "127.0.0.1:${LIFECYCLE_PORT}" \
    --dry-run \
    --default-idle-ttl 30m \
    --state-dir "${STORAGE_DIR}/state" \
    --audit-file "${STORAGE_DIR}/audit.jsonl"
  wait_http "http://127.0.0.1:${LIFECYCLE_PORT}/healthz"

  start_daemon che-policy-webhook \
    "${BIN_DIR}/che-policy-webhook" \
    --addr "127.0.0.1:${WEBHOOK_PORT}" \
    --policy-config "${CFG_DIR}/policy.yaml" \
    --audit-url "http://127.0.0.1:${LIFECYCLE_PORT}/v1/audit" \
    --stamp-secret-file "${STAMP_SECRET_FILE}"
  wait_http "http://127.0.0.1:${WEBHOOK_PORT}/healthz"

  start_daemon che-copilot-egress-proxy \
    "${BIN_DIR}/che-copilot-egress-proxy" \
    --addr "127.0.0.1:${PROXY_PORT}" \
    --enterprise-domains "local.ghe.com" \
    --enterprise-domain-only=true \
    --audit-url "http://127.0.0.1:${LIFECYCLE_PORT}/v1/audit"
  wait_http "http://127.0.0.1:${PROXY_PORT}/healthz"

  start_daemon che-ssh-ca \
    "${BIN_DIR}/che-ssh-ca" \
    --listen "127.0.0.1:${SSHCA_PORT}" \
    --ca-key "${CA_DIR}/ca_ed25519.pem" \
    --issuer "http://127.0.0.1:${OIDC_PORT}/local-tenant/v2.0" \
    --audience "che-local-client" \
    --jwks-url "http://127.0.0.1:${OIDC_PORT}/discovery/v2.0/keys" \
    --audit-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  wait_http "http://127.0.0.1:${SSHCA_PORT}/healthz"
  curl -fsS "http://127.0.0.1:${SSHCA_PORT}/ca.pub" >"${CA_DIR}/ca_ed25519.pub"

  echo "=== [4/6] Starting che-agent backed by local persistent storage (${WS_DIR}) ==="
  start_daemon che-agent \
    "${BIN_DIR}/che-agent" \
    --ssh-addr "127.0.0.1:${AGENT_SSH_PORT}" \
    --http-addr "127.0.0.1:${AGENT_HTTP_PORT}" \
    --ca-pubkey-file "${CA_DIR}/ca_ed25519.pub" \
    --host-key-file "${CA_DIR}/agent_host_ed25519.pem" \
    --owner-upn "${LOCAL_USER}" \
    --workspace "${WORKSPACE_NAME}" \
    --namespace "local-che" \
    --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}" \
    --heartbeat-interval 5s \
    --workdir "${WS_DIR}/projects"
  wait_http "http://127.0.0.1:${AGENT_HTTP_PORT}/healthz"

  echo "=== [5/6] Registering local pod IP in Copilot proxy & authenticating local user (${LOCAL_USER}) ==="
  curl -fsS -X POST "http://127.0.0.1:${PROXY_PORT}/v1/pods" \
    -H "Content-Type: application/json" \
    -H "X-Che-Internal-Token: ${CHE_INTERNAL_API_TOKEN}" \
    -d "{\"ip\":\"127.0.0.1\",\"workspace\":\"${WORKSPACE_NAME}\",\"namespace\":\"local-che\",\"actor\":\"${LOCAL_USER}\"}" >/dev/null

  curl -fsS "http://127.0.0.1:${OIDC_PORT}/token" | jq -r '.id_token' >"${JWT_TOKEN_FILE}"
  chmod 600 "${JWT_TOKEN_FILE}"
  "${BIN_DIR}/che-ssh-auth" login \
    --ca-url "http://127.0.0.1:${SSHCA_PORT}" \
    --token-file "${JWT_TOKEN_FILE}" \
    --key "${SSH_DIR}/che_ed25519"
  rm -f "${JWT_TOKEN_FILE}"
  "${BIN_DIR}/che-ssh-auth" config-ssh \
    --workspace "${WORKSPACE_NAME}" \
    --host "127.0.0.1" \
    --port "${AGENT_SSH_PORT}" \
    --user "dev" \
    --key "${SSH_DIR}/che_ed25519" \
    --ssh-config "${SSH_DIR}/config" \
    --strict-host-key-checking accept-new

  echo "=== [6/6] Local stack running ==="
  echo "  Local User:          ${LOCAL_USER}"
  echo "  Local Storage:       ${WS_DIR}/projects"
  echo "  Audit Log (JSONL):   ${STORAGE_DIR}/audit.jsonl"
  echo "  SSH Command:         ssh -F ${SSH_DIR}/config che.${WORKSPACE_NAME}"
  echo "  VS Code Remote URI:  $("${BIN_DIR}/che-ssh-auth" uri --workspace "${WORKSPACE_NAME}" --folder "${WS_DIR}/projects")"
}

verify_all() {
  echo "=== Verifying Live Local Deployment ==="

  echo "[1] Health & Prometheus /metrics across all services:"
  for svc in \
    "oidc:http://127.0.0.1:${OIDC_PORT}/healthz" \
    "ssh-ca:http://127.0.0.1:${SSHCA_PORT}/healthz" \
    "lifecycle:http://127.0.0.1:${LIFECYCLE_PORT}/healthz" \
    "policy-webhook:http://127.0.0.1:${WEBHOOK_PORT}/healthz" \
    "copilot-proxy:http://127.0.0.1:${PROXY_PORT}/healthz" \
    "che-agent:http://127.0.0.1:${AGENT_HTTP_PORT}/healthz"; do
    name="${svc%%:*}"
    url="${svc#*:}"
    printf "  %-16s %s\n" "${name}" "$(curl -fsS "${url}")"
  done

  echo "[2] Native OpenSSH exec via local user's Entra-compatible SSH cert + local storage persistence:"
  ssh -F "${SSH_DIR}/config" -o UserKnownHostsFile=/dev/null "che.${WORKSPACE_NAME}" \
    "pwd && echo 'persisted-by-local-user' > hello.txt && cat hello.txt"
  test -f "${WS_DIR}/projects/hello.txt" && echo "  Verified on host local storage: ${WS_DIR}/projects/hello.txt"

  echo "[3] Policy Webhook AdmissionReview (/mutate allow for local-devs + /validate deny for unauthorized group):"
  allow_res="$(curl -fsS -X POST "http://127.0.0.1:${WEBHOOK_PORT}/mutate" -H "Content-Type: application/json" -d '{
    "apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview",
    "request":{"uid":"local-1","operation":"CREATE","namespace":"local-che","name":"local-dev",
      "userInfo":{"username":"entra:'"${LOCAL_USER}"'","groups":["entra-group:local-devs","entra-group:local-copilot"]},
      "object":{"apiVersion":"workspace.devfile.io/v1alpha2","kind":"DevWorkspace",
        "metadata":{"name":"local-dev","namespace":"local-che","annotations":{"che.eclipse.org/template-name":"local-dev-copilot"}},
        "spec":{"started":true,"template":{"components":[{"name":"tools","container":{"image":"local"}}]}}}}
  }')"
  echo "  local-devs/local-copilot admitted: $(echo "${allow_res}" | jq -r '.response.allowed')"

  deny_res="$(curl -fsS -X POST "http://127.0.0.1:${WEBHOOK_PORT}/validate" -H "Content-Type: application/json" -d '{
    "apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview",
    "request":{"uid":"local-2","operation":"CREATE","namespace":"local-che","name":"unauth-ws",
      "userInfo":{"username":"entra:guest@localhost","groups":["entra-group:guests"]},
      "object":{"apiVersion":"workspace.devfile.io/v1alpha2","kind":"DevWorkspace",
        "metadata":{"name":"unauth-ws","namespace":"local-che","annotations":{"che.eclipse.org/template-name":"local-dev-copilot"}},
        "spec":{"started":true}}}
  }')"
  echo "  unauthorized guest admitted:       $(echo "${deny_res}" | jq -r '.response.allowed') ($(echo "${deny_res}" | jq -r '.response.status.message'))"

  echo "[4] Copilot Enterprise-Only Egress Proxy blocking api.openai.com:443:"
  proxy_code="$(curl -s -o /dev/null -w '%{http_connect}' -x "http://127.0.0.1:${PROXY_PORT}" -p https://api.openai.com || true)"
  echo "  CONNECT api.openai.com:443 proxy HTTP status: ${proxy_code}"
  test "${proxy_code}" = "403"

  echo "[5] Browser che-code /activity/tick + live JSONL audit log:"
  curl -fsS -X POST "http://127.0.0.1:${AGENT_HTTP_PORT}/activity/tick" >/dev/null
  sleep 0.3
  echo "  Recent audit events:"
  curl -fsS "http://127.0.0.1:${LIFECYCLE_PORT}/v1/audit?limit=10" | jq -c '.events[] | {action, actor, workspace, outcome}'

  echo "[6] Coder-Parity Live Checks (che-ssh-auth stat, immutable templates, MCP tools/list, port-share ACL):"
  "${BIN_DIR}/che-ssh-auth" stat --agent-url "http://127.0.0.1:${AGENT_HTTP_PORT}"
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/v1/templates/publish" -H "Content-Type: application/json" \
    -d '{"template_name":"local-dev-copilot","version":"v1.0.0","allowed_entra_groups":["local-devs"],"copilot_policy":"group-required","presets":[{"name":"standard","default":true,"parameters":{"CPU":"4"}}]}' >/dev/null 2>&1 || true
  mcp_tools="$(curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/mcp" -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq -r '.result.tools | map(.name) | join(", ")')"
  echo "  MCP tools exposed for Windows VS Code Copilot Agent Mode: ${mcp_tools}"
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/v1/shares" -H "Content-Type: application/json" \
    -d '{"id":"local-health","workspace":"'"${WORKSPACE_NAME}"'","namespace":"local-che","owner_upn":"'"${LOCAL_USER}"'","target_ip":"127.0.0.1","target_port":'"${AGENT_HTTP_PORT}"',"visibility":"group","allowed_entra_groups":["local-devs"]}' >/dev/null
  share_deny="$(curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-Email: guest@localhost" -H "X-Forwarded-Groups: guests" "http://127.0.0.1:${LIFECYCLE_PORT}/share/local-health/healthz")"
  share_allow="$(curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-Email: peer@localhost" -H "X-Forwarded-Groups: local-devs" "http://127.0.0.1:${LIFECYCLE_PORT}/share/local-health/healthz")"
  echo "  Port-share ACL proxy: non-member=${share_deny} (expect 403), Entra group member=${share_allow} (expect 200)"
  test "${share_deny}" = "403" && test "${share_allow}" = "200"

  echo "[7] Single-CLI Parity (list, templates, shares, build logs) & Persistent State Files:"
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/v1/builds/log" -H "Content-Type: application/json" \
    -d '{"workspace":"'"${WORKSPACE_NAME}"'","stage":"startup-script","message":"local workspace ready"}' >/dev/null
  "${BIN_DIR}/che-ssh-auth" list --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  "${BIN_DIR}/che-ssh-auth" templates list --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  "${BIN_DIR}/che-ssh-auth" shares list --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  "${BIN_DIR}/che-ssh-auth" logs --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}" --workspace "${WORKSPACE_NAME}"
  test -f "${STORAGE_DIR}/state/templates.json" && test -f "${STORAGE_DIR}/state/shares.json"
  echo "  Verified persistent state files: ${STORAGE_DIR}/state/{templates.json,shares.json}"

  echo "[8] Entra Group Quotas & Notification Dispatcher (v0.6.0):"
  "${BIN_DIR}/che-ssh-auth" quotas set --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}" --group local-devs --max-workspaces 3 --max-cpu 16 --max-memory-gib 32 --max-storage-gib 100
  "${BIN_DIR}/che-ssh-auth" quotas list --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  "${BIN_DIR}/che-ssh-auth" notify test --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  test -f "${STORAGE_DIR}/state/quotas.json"
  echo "  Verified persistent quota state: ${STORAGE_DIR}/state/quotas.json"

  echo "[9] Deployment Usage & FinOps Insights (v0.7.0):"
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/v1/insights/record" -H "Content-Type: application/json" \
    -d '{"user_upn":"'"${LOCAL_USER}"'","template_name":"local-dev-copilot","workspace":"'"${WORKSPACE_NAME}"'","ide":"windows-vscode-ssh","copilot_enabled":true,"prebuild_used":true,"active_minutes":25}' >/dev/null
  "${BIN_DIR}/che-ssh-auth" insights --lifecycle-url "http://127.0.0.1:${LIFECYCLE_PORT}"
  test -f "${STORAGE_DIR}/state/insights.json"
  echo "  Verified persistent insights state: ${STORAGE_DIR}/state/insights.json"

  echo "[10] Entra ID SCIM 2.0 Provisioning & GitHub Enterprise External Auth Broker (v0.8.0):"
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/scim/v2/Users" -H "Content-Type: application/scim+json" \
    -d '{"userName":"'"${LOCAL_USER}"'","displayName":"Local Dev","active":true}' >/dev/null
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/scim/v2/Groups" -H "Content-Type: application/scim+json" \
    -d '{"displayName":"local-devs","members":[{"value":"usr-1","display":"Local Dev"}]}' >/dev/null
  test -f "${STORAGE_DIR}/state/scim.json"
  curl -fsS -X POST "http://127.0.0.1:${LIFECYCLE_PORT}/v1/extauth/tokens" -H "Content-Type: application/json" \
    -d '{"user_upn":"'"${LOCAL_USER}"'","host":"corp.ghe.com","token":"ghu_local_enterprise"}' >/dev/null
  ghe_code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${LIFECYCLE_PORT}/v1/extauth/git-credential?user=${LOCAL_USER}&host=corp.ghe.com")"
  pub_code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${LIFECYCLE_PORT}/v1/extauth/git-credential?user=${LOCAL_USER}&host=github.com")"
  echo "  SCIM state persisted (scim.json); External Git Auth: corp.ghe.com=${ghe_code} (expect 200), github.com=${pub_code} (expect 403)"
  test "${ghe_code}" = "200" && test "${pub_code}" = "403"
  echo "=== ALL LOCAL DEPLOYMENT CHECKS PASSED ==="
}

status_all() {
  for pf in "${PID_DIR}"/*.pid; do
    [ -f "${pf}" ] || continue
    name="$(basename "${pf}" .pid)"
    pid="$(cat "${pf}")"
    if kill -0 "${pid}" 2>/dev/null; then
      printf "  %-28s RUNNING (pid=%s)\n" "${name}" "${pid}"
    else
      printf "  %-28s STOPPED (stale pid=%s)\n" "${name}" "${pid}"
    fi
  done
}

case "${1:-start}" in
  start)  start_all ;;
  verify) verify_all ;;
  status) status_all ;;
  stop)   stop_all ;;
  *) echo "Usage: $0 {start|verify|status|stop}" >&2; exit 1 ;;
esac
