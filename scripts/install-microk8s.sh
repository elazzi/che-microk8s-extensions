#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Turnkey deployment helper for Eclipse Che + Clean-Room MicroK8s Extensions
# on Ubuntu MicroK8s (Calico BGP routable IPv4, Dell PowerStore CSI,
# Azure Entra ID OIDC, Dual VS Code, and GitHub Copilot Enterprise-Only RBAC).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
KUBECTL="${KUBECTL:-microk8s kubectl}"
DRY_RUN="${DRY_RUN:-false}"

echo "=== [1/6] Preflight: Ubuntu MicroK8s, OIDC & PowerStore CSI ==="
if ! command -v microk8s >/dev/null 2>&1; then
  echo "ERROR: microk8s CLI not found. Install via: sudo snap install microk8s --classic" >&2
  exit 1
fi

if [ "${DRY_RUN}" = "true" ]; then
  echo "DRY_RUN=true: validating local manifests only."
  python3 "${REPO_ROOT}/scripts/validate-manifests.py" "${REPO_ROOT}/deploy"
  exit 0
fi

microk8s status --wait-ready >/dev/null
${KUBECTL} get storageclass powerstore-ext4 >/dev/null 2>&1 || \
  echo "WARNING: StorageClass 'powerstore-ext4' not found yet; applying deploy/storage/powerstore-storageclass.yaml..."

echo "=== [2/6] Applying Dell PowerStore CSI StorageClass & VolumeSnapshotClass ==="
${KUBECTL} apply -f "${REPO_ROOT}/deploy/storage/powerstore-storageclass.yaml"
${KUBECTL} apply -f "${REPO_ROOT}/deploy/storage/powerstore-volumesnapshotclass.yaml"

echo "=== [3/6] Deploying Redis session store & CheCluster (Entra ID OIDC + PowerStore) ==="
${KUBECTL} create namespace eclipse-che --dry-run=client -o yaml | ${KUBECTL} apply -f -
${KUBECTL} apply -f "${REPO_ROOT}/deploy/che/redis-session-store.yaml"
${KUBECTL} apply -f "${REPO_ROOT}/deploy/che/checluster-microk8s.yaml"

echo "=== [4/6] Deploying Clean-Room Extensions (Policy Webhook, SSH CA, Copilot Proxy, Lifecycle) ==="
${KUBECTL} apply -k "${REPO_ROOT}/deploy/extensions"

echo "=== [5/6] Generating TLS & Ed25519 SSH CA Secrets and Patching Webhook caBundle ==="
KUBECTL="${KUBECTL}" "${REPO_ROOT}/scripts/generate-webhook-certs.sh"

echo "=== [6/6] Applying Zero-Trust Workspace NetworkPolicies ==="
${KUBECTL} apply -f "${REPO_ROOT}/deploy/networking/zero-trust-workspace-netpol.yaml"

echo "=== Deployment Complete ==="
${KUBECTL} -n che-extensions get pods,svc
