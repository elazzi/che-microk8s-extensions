---
name: che-enterprise-architecture
description: >-
  Guides clean-room EPL-2.0 feature development, Console API proxy RBAC wiring,
  Enterprise Console SPA updates, offline race testing, and release packaging for
  elazzi/che-microk8s-extensions. Use when adding endpoints, UI views, MCP tools,
  or cutting a new release across che-lifecycle-controller and che-console.
---

# Che Enterprise Architecture & Release Workflow

Use this skill when extending `elazzi/che-microk8s-extensions` (`/home/user/Projects/elazzi-che/che-microk8s-extensions`). Always read `AGENTS.md` and `docs/CURRENT_STATE.md` first.

## 1. Adding a Backend API & Wiring Console Proxy RBAC

1. **Implement clean-room `EPL-2.0` package logic in `pkg/<domain>/`:**
   - Start every Go file with `// SPDX-License-Identifier: EPL-2.0`.
   - Persist mutable state atomically (`WriteFile(path+".tmp", raw, 0o640)` -> `os.Rename`) inside `--state-dir`.
   - Record security/state mutations to `audit.Logger` (`Record(audit.Event{...})`).
2. **Mount routes in `cmd/che-lifecycle-controller/main.go`:**
   - Register `/v1/<domain>` handlers on the main `http.ServeMux`.
   - Read caller identity from `X-Forwarded-User` and `X-Forwarded-Groups` (injected by `che-console` after verifying the HMAC session cookie).
3. **Gate Admin vs. Developer routes in `cmd/che-console/main.go` (`isAdminOnlyLifecycleRequest`):**
   - Admin-only mutations (`POST/PUT/DELETE /v1/quotas*`, `/v1/enterprise/*`, `/v1/scim/*`, `/v1/templates*`) must require `u.Role == "admin"`.
   - Developer self-service reads (`GET /v1/quotas/usage`, `GET /v1/enterprise/appearance`, `GET /v1/templates`) and caller-scoped workspace actions (`/v1/ws*`) are permitted for authenticated `"user"` sessions.

## 2. Updating the Enterprise Console SPA (`cmd/che-console/ui/index.html`)

Follow these UI invariants verified via Chrome DevTools (`127.0.0.1:9222`):
- **Layout:** Keep the fixed `240px` left navigation sidebar + `56px` single-line top bar (`0px` horizontal overflow at `1440×900`).
- **Admin vs. Developer Panel Gating:** Tag admin-only sidebar buttons and panels with `data-admin-only="true"` so `applyRoleVisibility(me.role)` hides them completely for standard developers.
- **Workspace Deduplication:** Always combine `/api/lifecycle/v1/workspaces` (heartbeat tracker) and `/api/lifecycle/v1/ws` (provisioned manager) through `mergeWorkspaces()` keyed by workspace name so a workspace never renders twice.
- **Table Hygiene:** Keep `white-space: nowrap` on action buttons and render explicit `<td colspan="...">` empty-state rows when lists are empty.
- **Dynamic Version:** Render `me.version` from `/auth/me` (`consoleVersion` in `cmd/che-console/auth.go`), never a hardcoded version string in HTML.

## 3. Validation & Release Checklist (`vX.Y.Z`)

1. Update version in:
   - `cmd/che-console/auth.go` (`const consoleVersion = "vX.Y.Z"`)
   - `charts/che-microk8s-extensions/Chart.yaml` (`version` & `appVersion`)
   - `CHANGELOG.md` and `docs/CURRENT_STATE.md`
2. Run the full offline gate:
   ```bash
   cd /home/user/Projects/elazzi-che/che-microk8s-extensions
   GOPROXY=off make check
   GOPROXY=off make all
   ```
3. Package release tarballs into `dist/` (`che-microk8s-extensions-vX.Y.Z-linux-amd64.tar.gz`, `che-ssh-auth-vX.Y.Z-windows-amd64.exe`, `SHA256SUMS`), commit source changes, tag `vX.Y.Z`, create the GitHub Release, and run `rm -rf dist && make clean` so `git status -s` stays clean.
