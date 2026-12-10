#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Post-deployment live smoke test for Eclipse Che + Clean-Room Extensions
# on an Ubuntu MicroK8s cluster.

set -euo pipefail

KUBECTL="${KUBECTL:-microk8s kubectl}"
NS_EXT="${CHE_EXT_NAMESPACE:-che-extensions}"
NS_CHE="${CHE_NAMESPACE:-eclipse-che}"
FAIL=0

pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; FAIL=$((FAIL + 1)); }

echo "=== Live MicroK8s Post-Deploy Verification ==="

# 1. Extension deployments ready
for dep in che-policy-webhook che-ssh-ca che-copilot-egress-proxy che-lifecycle-controller che-pod-sync; do
  ready="$(${KUBECTL} -n "${NS_EXT}" get deploy "${dep}" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo 0)"
  if [ "${ready:-0}" -ge 1 ]; then
    pass "Deployment ${NS_EXT}/${dep} ready (${ready} replica(s))"
  else
    fail "Deployment ${NS_EXT}/${dep} not ready"
  fi
done

# 2. Webhook caBundle populated on both Validating and Mutating configurations
for kind in validatingwebhookconfiguration mutatingwebhookconfiguration; do
  cabundle="$(${KUBECTL} get "${kind}" che-policy-webhook -o jsonpath='{.webhooks[0].clientConfig.caBundle}' 2>/dev/null || true)"
  if [ -n "${cabundle}" ]; then
    pass "${kind}/che-policy-webhook has non-empty caBundle"
  else
    fail "${kind}/che-policy-webhook missing caBundle (run ./scripts/generate-webhook-certs.sh)"
  fi
done

# 3. Automounted SSH User CA public key ConfigMap present in eclipse-che
if ${KUBECTL} -n "${NS_CHE}" get configmap che-ssh-ca-public-key -o jsonpath='{.data.ca\.pub}' 2>/dev/null | grep -q "^ssh-ed25519 "; then
  pass "Automounted ${NS_CHE}/che-ssh-ca-public-key contains valid Ed25519 CA key"
else
  fail "Missing or invalid ${NS_CHE}/che-ssh-ca-public-key ConfigMap"
fi

# 4. Dell PowerStore StorageClass & VolumeSnapshotClass
${KUBECTL} get storageclass powerstore-ext4 >/dev/null 2>&1 && pass "StorageClass powerstore-ext4 present" || fail "StorageClass powerstore-ext4 missing"
${KUBECTL} get volumesnapshotclass powerstore-snapclass >/dev/null 2>&1 && pass "VolumeSnapshotClass powerstore-snapclass present" || fail "VolumeSnapshotClass powerstore-snapclass missing"

# 5. Redis session store for Entra ID oauth2-proxy
${KUBECTL} -n "${NS_CHE}" get svc che-redis >/dev/null 2>&1 && pass "Redis session store ${NS_CHE}/che-redis present" || fail "Redis session store ${NS_CHE}/che-redis missing"

echo "=== Verification Complete (failures=${FAIL}) ==="
[ "${FAIL}" -eq 0 ]
