#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Rotates TLS certificates for che-policy-webhook and/or the Ed25519 OpenSSH
# User CA keypair for che-ssh-ca, patches webhook caBundles, and performs a
# rolling restart of affected Deployments on Ubuntu MicroK8s.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KUBECTL="${KUBECTL:-microk8s kubectl}"
NAMESPACE="${CHE_EXT_NAMESPACE:-che-extensions}"

echo "=== Rotating TLS & OpenSSH User CA secrets in ${NAMESPACE} ==="
KUBECTL="${KUBECTL}" CHE_EXT_NAMESPACE="${NAMESPACE}" "${SCRIPT_DIR}/generate-webhook-certs.sh"

echo "=== Rolling restart of che-policy-webhook and che-ssh-ca ==="
${KUBECTL} -n "${NAMESPACE}" rollout restart deployment/che-policy-webhook deployment/che-ssh-ca
${KUBECTL} -n "${NAMESPACE}" rollout status deployment/che-policy-webhook --timeout=120s
${KUBECTL} -n "${NAMESPACE}" rollout status deployment/che-ssh-ca --timeout=120s

echo "=== Rotation complete ==="
echo "Note: Existing workspace pods pick up the new automounted CA pubkey on restart; developers re-run 'che-ssh-auth login' to obtain certificates signed by the new CA."
