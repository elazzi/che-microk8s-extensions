#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Creates a Dell PowerStore CSI VolumeSnapshot of a per-workspace PVC on MicroK8s
# for rapid backup or warm thin-clone workspace provisioning.

set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 <namespace> <devworkspace-name> [snapshot-name]" >&2
  exit 1
fi

NAMESPACE="$1"
WORKSPACE="$2"
SNAP_CLASS="${POWERSTORE_SNAP_CLASS:-powerstore-snapclass}"
KUBECTL="${KUBECTL:-microk8s kubectl}"
TS="$(date -u +%Y%m%d-%H%M%S)"
SNAP_NAME="${3:-${WORKSPACE}-snap-${TS}}"

DW_ID="$(${KUBECTL} -n "${NAMESPACE}" get devworkspace "${WORKSPACE}" -o jsonpath='{.status.devworkspaceId}')"
if [ -z "${DW_ID}" ]; then
  echo "ERROR: could not resolve status.devworkspaceId for ${NAMESPACE}/${WORKSPACE}" >&2
  exit 1
fi

PVC_NAME="$(${KUBECTL} -n "${NAMESPACE}" get pvc -l "controller.devfile.io/devworkspace_id=${DW_ID}" -o jsonpath='{.items[0].metadata.name}')"
if [ -z "${PVC_NAME}" ]; then
  echo "ERROR: no per-workspace PVC found for devworkspaceId=${DW_ID} in namespace ${NAMESPACE}" >&2
  exit 1
fi

echo "Creating PowerStore CSI VolumeSnapshot '${SNAP_NAME}' from PVC '${PVC_NAME}' (${NAMESPACE})..."
cat <<EOF | ${KUBECTL} apply -f -
apiVersion: snapshot.storage.k8s.io/v1
kind: VolumeSnapshot
metadata:
  name: ${SNAP_NAME}
  namespace: ${NAMESPACE}
  labels:
    app.kubernetes.io/part-of: che-microk8s-extensions
    controller.devfile.io/devworkspace_id: ${DW_ID}
    controller.devfile.io/devworkspace_name: ${WORKSPACE}
spec:
  volumeSnapshotClassName: ${SNAP_CLASS}
  source:
    persistentVolumeClaimName: ${PVC_NAME}
EOF

echo "Snapshot requested. Check readiness with:"
echo "  ${KUBECTL} -n ${NAMESPACE} get volumesnapshot ${SNAP_NAME}"
