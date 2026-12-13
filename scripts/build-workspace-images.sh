#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
# Build and optionally push or MicroK8s-import the base + multi-language Eclipse Che workspace images.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAG="${CHE_WORKSPACE_TAG:-v2.0.2}"
REGISTRY="${CHE_IMAGE_REGISTRY:-docker.io/library}"
PUSH=false
MICROK8S_IMPORT=false
ONLY=""

usage() {
  cat <<'EOF'
Usage: scripts/build-workspace-images.sh [options]
  --tag <ver>          Image tag (default: v2.0.2)
  --registry <prefix>  Registry prefix (default: docker.io/library)
  --only <lang>        Build only one flavor: base | java21 | python | golang | node | intellij
  --push               Push built images to --registry
  --microk8s-import    Import built images directly into local MicroK8s containerd
  -h, --help           Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --registry) REGISTRY="${2%/}"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    --push) PUSH=true; shift ;;
    --microk8s-import) MICROK8S_IMPORT=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

BASE_IMAGE="${REGISTRY}/che-workspace:${TAG}"

if [ ! -x "${ROOT_DIR}/bin/che-agent" ]; then
  echo "[che-images] Building static bin/che-agent..."
  (cd "${ROOT_DIR}" && CGO_ENABLED=0 go build -trimpath -o bin/che-agent ./cmd/che-agent)
fi

build_and_export() {
  local name="$1"
  local dockerfile="$2"
  shift 2
  local img="${REGISTRY}/${name}:${TAG}"
  echo "[che-images] Building ${img} (${dockerfile})..."
  docker build -f "${dockerfile}" -t "${img}" "$@" "${ROOT_DIR}"
  if [ "${PUSH}" = "true" ]; then
    echo "[che-images] Pushing ${img}..."
    docker push "${img}"
  fi
  if [ "${MICROK8S_IMPORT}" = "true" ]; then
    echo "[che-images] Importing ${img} into MicroK8s containerd..."
    docker save "${img}" | microk8s ctr image import -
  fi
}

if [ -z "${ONLY}" ] || [ "${ONLY}" = "base" ]; then
  build_and_export "che-workspace" "${ROOT_DIR}/Dockerfile.workspace"
fi

for lang in java21 python golang node intellij; do
  if [ -z "${ONLY}" ] || [ "${ONLY}" = "${lang}" ]; then
    build_and_export "che-workspace-${lang}" "${ROOT_DIR}/docker/Dockerfile.workspace.${lang}" \
      --build-arg "BASE_IMAGE=${BASE_IMAGE}"
  fi
done

echo "[che-images] Done (tag=${TAG}, registry=${REGISTRY})."
