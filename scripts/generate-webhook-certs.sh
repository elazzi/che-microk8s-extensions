#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Generates self-signed TLS certificates for che-policy-webhook, an Ed25519
# OpenSSH User/Host CA keypair for che-ssh-ca, and shared control-plane secrets
# in the che-extensions namespace on Ubuntu MicroK8s.

set -euo pipefail

NAMESPACE="${CHE_EXT_NAMESPACE:-che-extensions}"
WEBHOOK_SVC="${WEBHOOK_SVC:-che-policy-webhook}"
KUBECTL="${KUBECTL:-microk8s kubectl}"
OUT_DIR="${OUT_DIR:-$(mktemp -d)}"
APPLY_TO_CLUSTER="${APPLY_TO_CLUSTER:-true}"

chmod 700 "${OUT_DIR}"

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl is required" >&2; exit 1; }
command -v ssh-keygen >/dev/null 2>&1 || { echo "ERROR: ssh-keygen is required" >&2; exit 1; }

echo "=== Generating TLS & OpenSSH CA artifacts in ${OUT_DIR} ==="

# 1. Webhook CA + Server TLS Certificate with SANs
cat >"${OUT_DIR}/webhook-ext.cnf" <<EOF
[req]
req_extensions = v3_req
distinguished_name = req_distinguished_name
prompt = no

[req_distinguished_name]
CN = ${WEBHOOK_SVC}.${NAMESPACE}.svc

[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = ${WEBHOOK_SVC}
DNS.2 = ${WEBHOOK_SVC}.${NAMESPACE}
DNS.3 = ${WEBHOOK_SVC}.${NAMESPACE}.svc
DNS.4 = ${WEBHOOK_SVC}.${NAMESPACE}.svc.cluster.local
EOF

openssl req -x509 -newkey rsa:4096 -sha256 -days 1825 -nodes \
  -keyout "${OUT_DIR}/ca.key" \
  -out "${OUT_DIR}/ca.crt" \
  -subj "/CN=che-policy-webhook-ca" >/dev/null 2>&1
chmod 600 "${OUT_DIR}/ca.key"

openssl req -newkey rsa:2048 -nodes \
  -keyout "${OUT_DIR}/tls.key" \
  -out "${OUT_DIR}/tls.csr" \
  -config "${OUT_DIR}/webhook-ext.cnf" >/dev/null 2>&1
chmod 600 "${OUT_DIR}/tls.key"

openssl x509 -req -in "${OUT_DIR}/tls.csr" \
  -CA "${OUT_DIR}/ca.crt" -CAkey "${OUT_DIR}/ca.key" -CAcreateserial \
  -out "${OUT_DIR}/tls.crt" -days 825 -sha256 \
  -extensions v3_req -extfile "${OUT_DIR}/webhook-ext.cnf" >/dev/null 2>&1

CA_BUNDLE="$(base64 -w 0 <"${OUT_DIR}/ca.crt")"

# 2. OpenSSH User/Host CA Ed25519 Keypair (PKCS#8 PEM for che-ssh-ca + OpenSSH pub for che-agent)
openssl genpkey -algorithm ED25519 -out "${OUT_DIR}/ssh_ca_ed25519.pem" >/dev/null 2>&1
chmod 600 "${OUT_DIR}/ssh_ca_ed25519.pem"
ssh-keygen -y -f "${OUT_DIR}/ssh_ca_ed25519.pem" >"${OUT_DIR}/ssh_ca_ed25519.pub"

# 3. Shared secrets written to 0600 files (never passed via --from-literal CLI argv)
openssl rand -hex 32 >"${OUT_DIR}/stamp-secret"
openssl rand -hex 32 >"${OUT_DIR}/relay-token"
openssl rand -hex 32 >"${OUT_DIR}/internal-api-token"
chmod 600 "${OUT_DIR}/stamp-secret" "${OUT_DIR}/relay-token" "${OUT_DIR}/internal-api-token"

echo "Generated:"
echo "  Webhook CA cert:  ${OUT_DIR}/ca.crt"
echo "  Webhook TLS cert: ${OUT_DIR}/tls.crt"
echo "  SSH User CA pub:  $(cat "${OUT_DIR}/ssh_ca_ed25519.pub")"

if [ "${APPLY_TO_CLUSTER}" != "true" ]; then
  echo "APPLY_TO_CLUSTER=${APPLY_TO_CLUSTER}; skipping kubectl apply."
  exit 0
fi

echo "=== Applying Secrets and ConfigMaps to namespace ${NAMESPACE} ==="
${KUBECTL} create namespace "${NAMESPACE}" --dry-run=client -o yaml | ${KUBECTL} apply -f -

${KUBECTL} -n "${NAMESPACE}" create secret tls che-policy-webhook-tls \
  --cert="${OUT_DIR}/tls.crt" \
  --key="${OUT_DIR}/tls.key" \
  --dry-run=client -o yaml | ${KUBECTL} apply -f -

${KUBECTL} -n "${NAMESPACE}" create secret generic che-policy-webhook-stamp \
  --from-file="stamp-secret=${OUT_DIR}/stamp-secret" \
  --dry-run=client -o yaml | ${KUBECTL} apply -f -

if ! ${KUBECTL} -n "${NAMESPACE}" get secret che-ssh-relay-secret >/dev/null 2>&1; then
  ${KUBECTL} -n "${NAMESPACE}" create secret generic che-ssh-relay-secret \
    --from-file="relay-token=${OUT_DIR}/relay-token" \
    --dry-run=client -o yaml | ${KUBECTL} apply -f -
fi

if ! ${KUBECTL} -n "${NAMESPACE}" get secret che-control-plane-secrets >/dev/null 2>&1; then
  ${KUBECTL} -n "${NAMESPACE}" create secret generic che-control-plane-secrets \
    --from-file="internal-api-token=${OUT_DIR}/internal-api-token" \
    --dry-run=client -o yaml | ${KUBECTL} apply -f -
fi

${KUBECTL} -n "${NAMESPACE}" create secret generic che-ssh-ca-key \
  --from-file="ca_ed25519.pem=${OUT_DIR}/ssh_ca_ed25519.pem" \
  --from-file="ca_ed25519=${OUT_DIR}/ssh_ca_ed25519.pem" \
  --from-file="ca_ed25519.pub=${OUT_DIR}/ssh_ca_ed25519.pub" \
  --dry-run=client -o yaml | ${KUBECTL} apply -f -

# Automounted CA public key ConfigMap for all DevWorkspace pods
if ${KUBECTL} get namespace eclipse-che >/dev/null 2>&1; then
  ${KUBECTL} -n eclipse-che create configmap che-ssh-ca-public-key \
    --from-file="ca.pub=${OUT_DIR}/ssh_ca_ed25519.pub" \
    --dry-run=client -o yaml | ${KUBECTL} apply -f -
  ${KUBECTL} -n eclipse-che label configmap che-ssh-ca-public-key \
    controller.devfile.io/mount-to-devworkspace=true \
    app.kubernetes.io/part-of=che.eclipse.org --overwrite
  ${KUBECTL} -n eclipse-che annotate configmap che-ssh-ca-public-key \
    controller.devfile.io/mount-path=/etc/che-ssh-ca \
    controller.devfile.io/mount-as=file --overwrite
fi

# Patch caBundle across all webhook entries for both Kustomize (-mutating/-validating) and legacy Helm names
patch_webhook_cabundle() {
  local kind="$1"
  local name="$2"
  if ${KUBECTL} get "${kind}" "${name}" >/dev/null 2>&1; then
    local count
    count="$(${KUBECTL} get "${kind}" "${name}" -o jsonpath='{.webhooks[*].name}' | wc -w)"
    local ops=""
    local idx=0
    while [ "${idx}" -lt "${count}" ]; do
      if [ -n "${ops}" ]; then
        ops="${ops},"
      fi
      ops="${ops}{\"op\":\"add\",\"path\":\"/webhooks/${idx}/clientConfig/caBundle\",\"value\":\"${CA_BUNDLE}\"}"
      idx=$((idx + 1))
    done
    if [ -n "${ops}" ]; then
      ${KUBECTL} patch "${kind}" "${name}" --type=json -p="[${ops}]"
      echo "Patched caBundle on ${kind}/${name} (${count} webhook rule(s))"
    fi
  fi
}

patch_webhook_cabundle validatingwebhookconfiguration che-policy-webhook-validating
patch_webhook_cabundle validatingwebhookconfiguration che-policy-webhook
patch_webhook_cabundle mutatingwebhookconfiguration che-policy-webhook-mutating
patch_webhook_cabundle mutatingwebhookconfiguration che-policy-webhook

echo "=== Done ==="
