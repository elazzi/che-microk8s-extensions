#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Generates self-signed TLS certificates for che-policy-webhook, an Ed25519
# OpenSSH User CA keypair for che-ssh-ca, and applies them as Kubernetes
# Secrets in the che-extensions namespace on Ubuntu MicroK8s.

set -euo pipefail

NAMESPACE="${CHE_EXT_NAMESPACE:-che-extensions}"
WEBHOOK_SVC="${WEBHOOK_SVC:-che-policy-webhook}"
KUBECTL="${KUBECTL:-microk8s kubectl}"
OUT_DIR="${OUT_DIR:-$(mktemp -d)}"
APPLY_TO_CLUSTER="${APPLY_TO_CLUSTER:-true}"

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

openssl req -newkey rsa:2048 -nodes \
  -keyout "${OUT_DIR}/tls.key" \
  -out "${OUT_DIR}/tls.csr" \
  -config "${OUT_DIR}/webhook-ext.cnf" >/dev/null 2>&1

openssl x509 -req -in "${OUT_DIR}/tls.csr" \
  -CA "${OUT_DIR}/ca.crt" -CAkey "${OUT_DIR}/ca.key" -CAcreateserial \
  -out "${OUT_DIR}/tls.crt" -days 825 -sha256 \
  -extensions v3_req -extfile "${OUT_DIR}/webhook-ext.cnf" >/dev/null 2>&1

CA_BUNDLE="$(base64 -w 0 <"${OUT_DIR}/ca.crt")"

# 2. OpenSSH User CA Ed25519 Keypair (PKCS#8 PEM for che-ssh-ca + OpenSSH pub for che-agent)
openssl genpkey -algorithm ED25519 -out "${OUT_DIR}/ssh_ca_ed25519.pem" >/dev/null 2>&1
chmod 600 "${OUT_DIR}/ssh_ca_ed25519.pem"
ssh-keygen -y -f "${OUT_DIR}/ssh_ca_ed25519.pem" >"${OUT_DIR}/ssh_ca_ed25519.pub"

# 3. HMAC-SHA256 stamp secret for che-policy-webhook anti-spoofing
STAMP_SECRET="$(openssl rand -hex 32)"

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
  --from-literal="stamp-secret=${STAMP_SECRET}" \
  --dry-run=client -o yaml | ${KUBECTL} apply -f -

${KUBECTL} -n "${NAMESPACE}" create secret generic che-ssh-ca-key \
  --from-file="ca_ed25519.pem=${OUT_DIR}/ssh_ca_ed25519.pem" \
  --from-file="ca_ed25519.pub=${OUT_DIR}/ssh_ca_ed25519.pub" \
  --dry-run=client -o yaml | ${KUBECTL} apply -f -

# Automounted CA public key ConfigMap for all DevWorkspace pods
${KUBECTL} -n eclipse-che create configmap che-ssh-ca-public-key \
  --from-file="ca.pub=${OUT_DIR}/ssh_ca_ed25519.pub" \
  --dry-run=client -o yaml | ${KUBECTL} apply -f -
${KUBECTL} -n eclipse-che label configmap che-ssh-ca-public-key \
  controller.devfile.io/mount-to-devworkspace=true \
  app.kubernetes.io/part-of=che.eclipse.org --overwrite
${KUBECTL} -n eclipse-che annotate configmap che-ssh-ca-public-key \
  controller.devfile.io/mount-path=/etc/che-ssh-ca \
  controller.devfile.io/mount-as=file --overwrite

# Patch caBundle on Validating & Mutating WebhookConfigurations if present
for kind in validatingwebhookconfiguration mutatingwebhookconfiguration; do
  if ${KUBECTL} get "${kind}" che-policy-webhook >/dev/null 2>&1; then
    ${KUBECTL} patch "${kind}" che-policy-webhook --type=json \
      -p="[{\"op\":\"replace\",\"path\":\"/webhooks/0/clientConfig/caBundle\",\"value\":\"${CA_BUNDLE}\"}]"
    echo "Patched caBundle on ${kind}/che-policy-webhook"
  fi
done

echo "=== Done ==="
