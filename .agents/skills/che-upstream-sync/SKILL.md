---
name: che-upstream-sync
description: >-
  Audits upstream Eclipse Che and DevWorkspace repositories (eclipse-che/che,
  eclipse-che/che-dashboard, eclipse-che/che-operator,
  devfile/devworkspace-operator, and che-incubator/che-code), triages new main
  commits and open bugfix/security PRs, cherry-picks clean high-value fixes
  with -x provenance into elazzi/* forks, verifies per-repo tests, and pushes.
  Use whenever the user asks to check upstream updates, cherry-pick fixes from
  original Che sources, or sync forks.
---
<!-- SPDX-License-Identifier: EPL-2.0 -->

# Upstream Eclipse Che & DevWorkspace Sync Runbook

Use this skill to safely identify and cherry-pick valuable upstream bugfixes, security patches, and CVE dependency bumps from the original Eclipse Che and DevWorkspace repositories into `/home/user/Projects/elazzi-che/{che,che-dashboard,che-operator,devworkspace-operator}`.

## 1. Run Upstream Triage Script

Always start by running [`audit-upstream.sh`](./scripts/audit-upstream.sh) (add `--clone-missing` if `devworkspace-operator` is not cloned locally yet):

```bash
/home/user/Projects/elazzi-che/che-microk8s-extensions/.agents/skills/che-upstream-sync/scripts/audit-upstream.sh
```

The script checks:
1. Upstream `main` HEAD vs local fork history (new upstream commits merged since fork/sync).
2. Up to 15 recently updated open PRs per upstream repo, checking:
   - **`[ALREADY_PICKED]`**: Commit/head SHA already referenced via `(cherry picked from commit ...)` in local `git log`.
   - **`[SKIP_WORKFLOW]`**: Modifies `.github/workflows/*` (blocked by OAuth token `workflow` scope unless pushed separately with `workflow` scope).
   - **`[SKIP_WIP]`**: Marked `[WIP]` or `[poc]`.
   - **`[CANDIDATE_CLEAN]` / `[CANDIDATE_CONFLICT]`**: Tested dry-run via `git apply --check` against local `HEAD`.
3. Recent commits on `che-incubator/che-code` for upstream Browser IDE CVE awareness.

## 2. Value Criteria (What to Pick vs. Skip)

- **Cherry-pick (`git cherry-pick -x`)**:
  - Multi-tenant security fixes (`CRW-*`, operator namespace scoping like `devworkspace-operator#1753` + `che-operator#2291`).
  - Workspace runtime, `PATH`, reconciler, or UI parameter bugs (`che-dashboard#1724`, `#1708`, `#1707`, `devworkspace-operator#1728`).
  - Clean security dependency bumps (`lodash`, `ws`, `undici`, `follow-redirects`, etc.) when non-conflicting.
- **Skip**:
  - Speculative `[poc]` / `[WIP]` feature branches without test coverage.
  - Large cross-cutting refactors targeting OpenShift-only routes/SCCs when they conflict heavily or add zero Ubuntu MicroK8s benefit.
  - `.github/workflows/*` changes or any external AGPL/prohibited product code.

## 3. Shallow-Clone Cherry-Pick & Per-Repo Test Commands

Local clones are often shallow (`--depth=1`), so **always deepen upstream history** first:

```bash
git fetch --depth=150 https://github.com/<upstream>.git main
git fetch --depth=50 https://github.com/<upstream>.git pull/<PR>/head:refs/remotes/upstream/pr-<PR>
git cherry-pick -x <commit-sha>...
```

After cherry-picking cleanly, run the matching test gates before pushing:

| Fork | Verification Gate |
| :--- | :--- |
| `che-dashboard` | `cd packages/dashboard-frontend && ../../node_modules/.bin/jest <touched-and-enterprise-specs>` (+ `tsc -p . --noEmit` check on touched files) |
| `che-operator` | `GOPROXY=off go test -mod=vendor ./pkg/common/diffs/... ./pkg/deploy/devworkspace/...` (or touched packages) + `validate-manifests.py config/samples/microk8s-enterprise` |
| `devworkspace-operator` | `go test ./pkg/config/... ./pkg/provision/sync/...` (or touched packages) |
| `che` | Verify `MICROK8S_ENTERPRISE.md` links/versions match any newly picked operator/dashboard fixes |

Always verify zero prohibited third-party product strings in non-vendored files, push verified commits to `origin/main`, and update `che/MICROK8S_ENTERPRISE.md` if fork capabilities changed.
