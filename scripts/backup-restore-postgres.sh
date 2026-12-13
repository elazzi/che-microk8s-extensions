#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
# Backup & restore utility for Eclipse Che Enterprise PostgreSQL control-plane state.
# Supports SHA-256 integrity verification and optional AES-256-CBC PBKDF2 encryption
# when CHE_BACKUP_PASSPHRASE is set in the environment.
set -euo pipefail
umask 077

usage() {
  cat <<'EOF'
Usage:
  scripts/backup-restore-postgres.sh backup  --db-url <postgres://...> --out-dir <dir> [--retain <N>]
  scripts/backup-restore-postgres.sh restore --db-url <postgres://...> --file <backup.sql.gz[.enc]>

Environment:
  CHE_BACKUP_PASSPHRASE  Optional passphrase for AES-256-CBC (PBKDF2) encryption/decryption.
EOF
}

CMD="${1:-}"
[ $# -gt 0 ] && shift

DB_URL="${CHE_DATABASE_URL:-}"
OUT_DIR=""
IN_FILE=""
RETAIN=14

while [ $# -gt 0 ]; do
  case "$1" in
    --db-url) DB_URL="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --file) IN_FILE="$2"; shift 2 ;;
    --retain) RETAIN="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; usage; exit 1 ;;
  esac
done

case "${CMD}" in
  backup)
    if [ -z "${DB_URL}" ] || [ -z "${OUT_DIR}" ]; then
      echo "ERROR: --db-url and --out-dir are required for backup" >&2
      usage
      exit 1
    fi
    mkdir -p "${OUT_DIR}"
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    BASE="${OUT_DIR}/che-control-plane-${TS}.sql.gz"
    echo "[che-pg-backup] Dumping PostgreSQL control-plane database..."
    pg_dump --clean --if-exists --no-owner --no-privileges "${DB_URL}" | gzip -9 > "${BASE}"
    FINAL="${BASE}"
    if [ -n "${CHE_BACKUP_PASSPHRASE:-}" ]; then
      FINAL="${BASE}.enc"
      openssl enc -aes-256-cbc -pbkdf2 -iter 200000 -salt \
        -pass env:CHE_BACKUP_PASSPHRASE -in "${BASE}" -out "${FINAL}"
      rm -f "${BASE}"
    fi
    sha256sum "${FINAL}" > "${FINAL}.sha256"
    echo "[che-pg-backup] Wrote ${FINAL} (+ .sha256)"
    if [ "${RETAIN}" -gt 0 ] 2>/dev/null; then
      # Prune oldest backups beyond RETAIN count.
      ls -1t "${OUT_DIR}"/che-control-plane-*.sql.gz* 2>/dev/null \
        | grep -v '\.sha256$' \
        | tail -n +"$((RETAIN + 1))" \
        | while read -r old; do rm -f "${old}" "${old}.sha256"; done || true
    fi
    ;;

  restore)
    if [ -z "${DB_URL}" ] || [ -z "${IN_FILE}" ]; then
      echo "ERROR: --db-url and --file are required for restore" >&2
      usage
      exit 1
    fi
    if [ ! -f "${IN_FILE}" ]; then
      echo "ERROR: backup file not found: ${IN_FILE}" >&2
      exit 1
    fi
    if [ -f "${IN_FILE}.sha256" ]; then
      echo "[che-pg-restore] Verifying SHA-256 checksum..."
      sha256sum -c "${IN_FILE}.sha256"
    fi
    echo "[che-pg-restore] Restoring ${IN_FILE} into PostgreSQL..."
    if [[ "${IN_FILE}" == *.enc ]]; then
      if [ -z "${CHE_BACKUP_PASSPHRASE:-}" ]; then
        echo "ERROR: CHE_BACKUP_PASSPHRASE is required to decrypt ${IN_FILE}" >&2
        exit 1
      fi
      openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
        -pass env:CHE_BACKUP_PASSPHRASE -in "${IN_FILE}" \
        | gunzip -c | psql -v ON_ERROR_STOP=1 "${DB_URL}"
    else
      gunzip -c "${IN_FILE}" | psql -v ON_ERROR_STOP=1 "${DB_URL}"
    fi
    echo "[che-pg-restore] Restore completed cleanly."
    ;;

  *)
    usage
    exit 1
    ;;
esac
