#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Renders deploy/ manifests into an output directory by substituting all
# placeholder values from a single cluster.env file, then validates every
# rendered Kubernetes/JSON manifest.

set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <cluster.env> [output-dir]" >&2
  exit 1
fi

ENV_FILE="$1"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${2:-${REPO_ROOT}/rendered}"

if [ ! -f "${ENV_FILE}" ]; then
  echo "ERROR: env file not found: ${ENV_FILE}" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

: "${CHE_DOMAIN:?CHE_DOMAIN is required}"
: "${SSH_DOMAIN:?SSH_DOMAIN is required}"
: "${AZURE_ENTRA_TENANT_ID:?AZURE_ENTRA_TENANT_ID is required}"
: "${CHE_APP_CLIENT_ID:?CHE_APP_CLIENT_ID is required}"
: "${OID_BACKEND_DEVS:?OID_BACKEND_DEVS is required}"
: "${OID_PLATFORM_ADMINS:?OID_PLATFORM_ADMINS is required}"
: "${OID_FINANCE_RESTRICTED:?OID_FINANCE_RESTRICTED is required}"
: "${OID_COPILOT_ENTERPRISE:?OID_COPILOT_ENTERPRISE is required}"
: "${GHE_ENTERPRISE_DOMAIN:?GHE_ENTERPRISE_DOMAIN is required}"

IMAGE_REGISTRY="${IMAGE_REGISTRY:-ghcr.io/elazzi}"
IMAGE_TAG="${IMAGE_TAG:-latest}"
CALICO_ROUTABLE_CIDR="${CALICO_ROUTABLE_CIDR:-10.220.0.0/16}"
CORP_WORKSTATION_CIDR="${CORP_WORKSTATION_CIDR:-10.10.0.0/16}"
POWERSTORE_STORAGE_CLASS="${POWERSTORE_STORAGE_CLASS:-powerstore-ext4}"
POWERSTORE_SNAP_CLASS="${POWERSTORE_SNAP_CLASS:-powerstore-snapclass}"
POWERSTORE_DEFAULT_SIZE="${POWERSTORE_DEFAULT_SIZE:-30Gi}"

rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"
cp -R "${REPO_ROOT}/deploy/." "${OUT_DIR}/"
rm -f "${OUT_DIR}/config.env.example"

python3 - "${OUT_DIR}" <<PYEOF
import os, pathlib, sys

root = pathlib.Path(sys.argv[1])
replacements = {
    "<CHE_DOMAIN>": os.environ["CHE_DOMAIN"],
    "che.corp.example.com": os.environ["CHE_DOMAIN"],
    "ws.che.corp": os.environ["SSH_DOMAIN"],
    "<AZURE_ENTRA_TENANT_ID>": os.environ["AZURE_ENTRA_TENANT_ID"],
    "<TENANT_ID>": os.environ["AZURE_ENTRA_TENANT_ID"],
    "<CHE_APP_CLIENT_ID>": os.environ["CHE_APP_CLIENT_ID"],
    "<OID-BACKEND-DEVS>": os.environ["OID_BACKEND_DEVS"],
    "<OID-PLATFORM-ADMINS>": os.environ["OID_PLATFORM_ADMINS"],
    "<OID-FINANCE-RESTRICTED>": os.environ["OID_FINANCE_RESTRICTED"],
    "<OID-COPILOT-ENTERPRISE>": os.environ["OID_COPILOT_ENTERPRISE"],
    "contoso.ghe.com": os.environ["GHE_ENTERPRISE_DOMAIN"],
    "<ENTERPRISE_GHE_DOMAIN>": os.environ["GHE_ENTERPRISE_DOMAIN"],
    "ghcr.io/elazzi": os.environ.get("IMAGE_REGISTRY", "ghcr.io/elazzi"),
    ":latest": ":" + os.environ.get("IMAGE_TAG", "latest"),
    "powerstore-ext4": os.environ.get("POWERSTORE_STORAGE_CLASS", "powerstore-ext4"),
    "powerstore-snapclass": os.environ.get("POWERSTORE_SNAP_CLASS", "powerstore-snapclass"),
}

count = 0
for path in root.rglob("*"):
    if not path.is_file() or path.suffix not in (".yaml", ".yml", ".json", ".example", ".ps1"):
        continue
    text = path.read_text(encoding="utf-8")
    updated = text
    for old, new in replacements.items():
        updated = updated.replace(old, new)
    if updated != text:
        path.write_text(updated, encoding="utf-8")
        count += 1

print(f"Rendered {count} file(s) into {root}")
PYEOF

python3 "${REPO_ROOT}/scripts/validate-manifests.py" "${OUT_DIR}"
echo "Rendered & validated cluster manifests are ready in: ${OUT_DIR}"
