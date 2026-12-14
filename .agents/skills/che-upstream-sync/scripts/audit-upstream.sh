#!/usr/bin/env bash
# SPDX-License-Identifier: EPL-2.0
#
# Audits upstream Eclipse Che and DevWorkspace repositories against local
# elazzi/* forks in /home/user/Projects/elazzi-che/ and classifies candidate
# commits/PRs for safe -x cherry-picking.

set -euo pipefail

BASE_DIR="${CHE_FORKS_DIR:-/home/user/Projects/elazzi-che}"
CLONE_MISSING=0
if [ "${1:-}" = "--clone-missing" ]; then
  CLONE_MISSING=1
fi

if ! command -v gh >/dev/null 2>&1; then
  echo "ERROR: 'gh' CLI is required for upstream PR inspection." >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: 'python3' is required for PR/commit JSON classification." >&2
  exit 1
fi

PAIRS=(
  "che:eclipse-che/che"
  "che-dashboard:eclipse-che/che-dashboard"
  "che-operator:eclipse-che/che-operator"
  "devworkspace-operator:devfile/devworkspace-operator"
)

for pair in "${PAIRS[@]}"; do
  local_name="${pair%%:*}"
  upstream="${pair##*:}"
  repo_dir="${BASE_DIR}/${local_name}"

  echo "==============================================================================="
  echo "REPO: ${local_name}  <--  upstream: ${upstream}"
  echo "==============================================================================="

  if [ ! -d "${repo_dir}/.git" ]; then
    if [ "${CLONE_MISSING}" -eq 1 ]; then
      git clone --depth=100 "https://github.com/elazzi/${local_name}.git" "${repo_dir}"
    else
      echo "  [MISSING_LOCAL_CLONE] ${repo_dir} (re-run with --clone-missing to clone elazzi/${local_name})"
      continue
    fi
  fi

  local_head="$(git -C "${repo_dir}" rev-parse --short=10 HEAD)"
  upstream_head="$(git ls-remote "https://github.com/${upstream}.git" refs/heads/main | awk '{print $1}')"
  upstream_short="${upstream_head:0:10}"
  picked_shas="$(git -C "${repo_dir}" log -n 200 --format='%B' | grep -oE '\(cherry picked from commit [0-9a-f]+\)' | awk '{gsub(/\)/,"",$5); print $5}' || true)"

  main_status="UNKNOWN"
  if git -C "${repo_dir}" cat-file -e "${upstream_head}^{commit}" 2>/dev/null; then
    main_status="SYNCED_WITH_UPSTREAM_MAIN (${upstream_short})"
  else
    main_status="UPSTREAM_MAIN_AHEAD (upstream=${upstream_short}, local_head=${local_head})"
  fi
  echo "  Status: ${main_status}"

  echo "  --- Open Upstream PRs (top 15 recently updated) ---"
  pulls_file="$(mktemp)"
  gh api "repos/${upstream}/pulls?state=open&sort=updated&direction=desc&per_page=15" > "${pulls_file}"
  python3 - "${pulls_file}" "${picked_shas}" "${upstream}" "${repo_dir}" <<'PY'
import json, subprocess, sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    pulls = json.load(fh)
picked = set(sys.argv[2].split())
upstream = sys.argv[3]
repo_dir = sys.argv[4]

for pr in pulls:
    num = pr["number"]
    title = pr["title"].strip()
    head_sha = pr["head"]["sha"]
    low = title.lower()

    if any(p.startswith(head_sha[:10]) or head_sha.startswith(p) for p in picked):
        print(f"  [ALREADY_PICKED]     #{num:<5} {head_sha[:10]}  {title}")
        continue

    if low.startswith("[wip]") or low.startswith("[poc]") or "wip" in low.split():
        print(f"  [SKIP_WIP]           #{num:<5} {head_sha[:10]}  {title}")
        continue

    files_out = subprocess.check_output(
        ["gh", "api", f"repos/{upstream}/pulls/{num}/files", "--jq", ".[].filename"],
        text=True,
    ).splitlines()
    if any(f.startswith(".github/workflows/") for f in files_out):
        print(f"  [SKIP_WORKFLOW]      #{num:<5} {head_sha[:10]}  {title}")
        continue

    commits_out = subprocess.check_output(
        ["gh", "api", f"repos/{upstream}/pulls/{num}/commits", "--jq", ".[].sha"],
        text=True,
    ).splitlines()
    if commits_out and all(any(c.startswith(p) or p.startswith(c[:10]) for p in picked) for c in commits_out):
        print(f"  [ALREADY_PICKED]     #{num:<5} {head_sha[:10]}  {title}")
        continue

    diff_proc = subprocess.run(
        ["gh", "api", f"repos/{upstream}/pulls/{num}", "-H", "Accept: application/vnd.github.v3.diff"],
        capture_output=True,
    )
    if diff_proc.returncode != 0:
        print(f"  [WARN_DIFF_ERR]      #{num:<5} {head_sha[:10]}  {title}")
        continue

    apply_proc = subprocess.run(
        ["git", "-C", repo_dir, "apply", "--check", "-"],
        input=diff_proc.stdout,
        capture_output=True,
    )
    tag = "[CANDIDATE_CLEAN]   " if apply_proc.returncode == 0 else "[CANDIDATE_CONFLICT]"
    print(f"  {tag} #{num:<5} {head_sha[:10]}  {title}")
PY
  rm -f "${pulls_file}"
done

echo "==============================================================================="
echo "WATCH-ONLY: che-incubator/che-code (latest 5 upstream main commits)"
echo "==============================================================================="
gh api "repos/che-incubator/che-code/commits?per_page=5" \
  --jq '.[] | "  \(.sha[0:10])  \(.commit.committer.date)  \(.commit.message | split("\n")[0])"'
