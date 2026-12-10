#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Pre-flight readiness doctor for Ubuntu MicroK8s + Calico BGP + Dell PowerStore CSI
# + Azure Entra ID OIDC + Eclipse Che Clean-Room Extensions.

set -euo pipefail

KUBECTL="${KUBECTL:-microk8s kubectl}"
APISERVER_ARGS="${APISERVER_ARGS:-/var/snap/microk8s/current/args/kube-apiserver}"
PASS=0
WARN=0
FAIL=0

ok()   { echo "[PASS] $*"; PASS=$((PASS + 1)); }
warn() { echo "[WARN] $*"; WARN=$((WARN + 1)); }
fail() { echo "[FAIL] $*"; FAIL=$((FAIL + 1)); }

echo "=== Ubuntu MicroK8s Eclipse Che Pre-Flight Doctor ==="

if command -v microk8s >/dev/null 2>&1; then
  ok "microk8s binary installed"
else
  fail "microk8s binary not found"
fi

if [ -f "${APISERVER_ARGS}" ]; then
  if grep -q -- "--oidc-issuer-url=https://login.microsoftonline.com/" "${APISERVER_ARGS}"; then
    ok "kube-apiserver Azure Entra ID --oidc-issuer-url configured"
  else
    fail "kube-apiserver missing Azure Entra ID --oidc-issuer-url in ${APISERVER_ARGS}"
  fi
  if grep -q -- "--oidc-groups-claim=groups" "${APISERVER_ARGS}"; then
    ok "kube-apiserver --oidc-groups-claim=groups configured"
  else
    fail "kube-apiserver missing --oidc-groups-claim=groups in ${APISERVER_ARGS}"
  fi
else
  warn "Cannot inspect ${APISERVER_ARGS} on this host (run on MicroK8s control-plane node)"
fi

if command -v microk8s >/dev/null 2>&1 && microk8s status >/dev/null 2>&1; then
  if ${KUBECTL} get storageclass powerstore-ext4 >/dev/null 2>&1; then
    ok "Dell PowerStore StorageClass 'powerstore-ext4' present"
  else
    warn "StorageClass 'powerstore-ext4' not yet created"
  fi
  if ${KUBECTL} -n eclipse-che get svc che-redis >/dev/null 2>&1; then
    ok "Redis session store (eclipse-che/che-redis) present for oauth2-proxy"
  else
    warn "Redis session store not yet deployed in eclipse-che"
  fi
  if ${KUBECTL} -n che-extensions get deploy che-policy-webhook che-ssh-ca che-copilot-egress-proxy che-lifecycle-controller che-pod-sync >/dev/null 2>&1; then
    ok "All 5 che-extensions deployments present"
  else
    warn "Some che-extensions deployments are not yet installed"
  fi
else
  warn "MicroK8s cluster not reachable from current shell; skipped live kubectl checks"
fi

echo "=== Summary: PASS=${PASS} WARN=${WARN} FAIL=${FAIL} ==="
[ "${FAIL}" -eq 0 ]
