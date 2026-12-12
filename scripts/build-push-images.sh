#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Builds (and optionally pushes) all 8 clean-room distroless/Alpine container
# images from Dockerfile plus the Windows che-ssh-auth.exe release artifact
# with SHA256SUMS. Rejects mutable :latest tags on PUSH=true unless explicitly
# overridden with ALLOW_MUTABLE_LATEST=true.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
REGISTRY="${IMAGE_REGISTRY:-ghcr.io/elazzi}"
TAG="${IMAGE_TAG:-v2.0.1}"
PUSH="${PUSH:-false}"
ALLOW_MUTABLE_LATEST="${ALLOW_MUTABLE_LATEST:-false}"

if [ -z "${TAG}" ]; then
  echo "ERROR: IMAGE_TAG must not be empty" >&2
  exit 1
fi

if [ "${PUSH}" = "true" ] && [ "${TAG}" = "latest" ] && [ "${ALLOW_MUTABLE_LATEST}" != "true" ]; then
  echo "ERROR: refusing to push mutable ':latest' tag. Set an immutable release IMAGE_TAG (e.g. v2.0.1) or set ALLOW_MUTABLE_LATEST=true to override." >&2
  exit 1
fi

TARGETS=(
  che-agent
  che-ssh-ca
  che-policy-webhook
  che-copilot-egress-proxy
  che-lifecycle-controller
  che-pod-sync
  che-console
  che-ssh-relay
)

cd "${REPO_ROOT}"

echo "=== Building Windows che-ssh-auth.exe release artifact ==="
mkdir -p dist
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
  -o dist/che-ssh-auth.exe ./cmd/che-ssh-auth
(cd dist && sha256sum che-ssh-auth.exe > SHA256SUMS)
cat dist/SHA256SUMS

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker CLI not found" >&2
  exit 1
fi

for target in "${TARGETS[@]}"; do
  img="${REGISTRY}/${target}:${TAG}"
  echo "=== Building image ${img} (target=${target}) ==="
  docker build --target "${target}" -t "${img}" .
  if [ "${PUSH}" = "true" ]; then
    echo "Pushing ${img}..."
    docker push "${img}"
  fi
done

echo "=== Build complete (TAG=${TAG}, PUSH=${PUSH}) ==="
