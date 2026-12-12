---
name: che-enterprise-architecture
description: >-
  Guides clean-room EPL-2.0 feature development, PostgreSQL HA store persistence,
  X-Che-Internal-Token control-plane auth, Console API allowlist RBAC, SSE/bootstrap
  SPA updates, offline -race testing, and release packaging for
  elazzi/che-microk8s-extensions. Use when adding endpoints, UI views, MCP tools,
  or cutting a new release across che-lifecycle-controller and che-console.
---
<!-- SPDX-License-Identifier: EPL-2.0 -->

# Che Enterprise Architecture & Release Workflow (`v2.0.1`)

Use this skill when extending `elazzi/che-microk8s-extensions` (`/home/user/Projects/elazzi-che/che-microk8s-extensions`). Always read `AGENTS.md` and `docs/CURRENT_STATE.md` first.

## 1. Adding a Backend API, PostgreSQL HA Persistence & Console RBAC

1. **Implement clean-room `EPL-2.0` package logic in `pkg/<domain>/`:**
   - Start every Go file with `// SPDX-License-Identifier: EPL-2.0`.
   - Wrap inbound request bodies with `http.MaxBytesReader(w, r.Body, 256<<10)` (or `1<<20` for catalog/audit payloads).
   - Persist state via `pkg/store.Store` (`SaveJSON` / `CompareAndSwapJSON` for PostgreSQL 16 `che_kv_state` HA) and atomic `0600` file writes (`pkg/store/filestore.go`). When supporting both `SetPersister` and `SetStateFile`, keep PostgreSQL authoritative if `state_key` exists and auto-migrate local JSON only when PostgreSQL is empty on first upgrade.
   - Publish live UI mutations to `store.EventHub` (`Publish`) and record security/state events to `audit.Logger`.
   - If the package makes outbound HTTP calls to user/admin-configured URLs, always use `pkg/netguard.NewSafeHTTPClient` to block Cloud IMDS (`169.254.0.0/16`) and control-plane loopback SSRF.
2. **Mount routes behind `internalAuthMiddleware` in `cmd/che-lifecycle-controller/main.go`:**
   - `che-lifecycle-controller` binds `127.0.0.1:8090` by default and requires constant-time `X-Che-Internal-Token` (`CHE_INTERNAL_API_TOKEN`) or a verified `che_sa_*` Service Account bearer token (which strips client-supplied `X-Forwarded-*` / `X-Che-Role` headers and enforces SA role scopes).
   - Never expose unauthenticated endpoints on `che-lifecycle-controller` other than `/healthz` and `/readyz`.
   - Enforce object-level ownership (`strings.EqualFold(owner, callerEmail) || callerRole == "admin"`) inside handlers, `/v1/bootstrap`, `/v1/events/stream` SSE filtering, and MCP tools (`pkg/mcpserver`).
3. **Allowlist Developer vs. Admin routes in `cmd/che-console/auth.go` (`isDeveloperAllowedAPIRequest`):**
   - `che-console` uses a strict **route + HTTP method allowlist** (never a denylist) for `"user"` sessions and injects `X-Che-Internal-Token` plus verified `X-Forwarded-Email` / `X-Forwarded-Groups` / `X-Che-Role` server-side.
   - Keep `--trust-forwarded-headers=false` by default; CSRF/CSWSH middleware (`Sec-Fetch-Site` / `Origin`) and security headers (`CSP`, `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `HSTS`) wrap all console responses.

## 2. Updating the Enterprise Console SPA (`cmd/che-console/ui/index.html`)

Follow these UI & XSS invariants verified via Chrome DevTools (`127.0.0.1:9222`):
- **Layout & Live Push:** Keep the fixed `240px` left sidebar + `56px` single-line top bar (`0px` horizontal overflow at `1440×960`). Hydrate initial state via single-call `/api/lifecycle/v1/bootstrap` and subscribe to `/api/lifecycle/v1/events/stream` via `EventSource` with fallback polling.
- **XSS-Safe Rendering:** Use `esc(...)` for HTML text/attribute bodies, **and always use `jsArg(...)` (never `'${esc(...)}'`)** inside inline JS handlers (`onclick=...`) because HTML attribute decoding restores `&#39;` to `'` before JS execution. JSON-encode Go template replacements in `cmd/che-console/main.go`.
- **Session Hygiene:** Never store session tokens in `sessionStorage`, `localStorage`, JSON responses, or `?_cs=` query parameters—rely strictly on the `HttpOnly` cookie (`credentials: 'same-origin'`).
- **Admin vs. Developer Gating:** Tag admin-only elements with `.admin-only` / `data-admin-only="true"`, deduplicate workspaces via `mergeWorkspaces()`, and render `me.version` dynamically from `/auth/me`.

## 3. Validation & Release Checklist (`vX.Y.Z`)

1. Align version strings across:
   - `cmd/che-console/main.go` (`const consoleVersion = "vX.Y.Z"`)
   - `charts/che-microk8s-extensions/Chart.yaml` & `values.yaml` (`version`, `appVersion`, `image.tag`)
   - `terraform/aws-private-vpn-lab/variables.tf` (`che_release_version` default)
   - `CHANGELOG.md`, `README.md`, and `docs/CURRENT_STATE.md`
2. Run the full offline & IaC verification gates:
   ```bash
   cd /home/user/Projects/elazzi-che/che-microk8s-extensions
   GOPROXY=off make check
   GOPROXY=off make all
   (cd terraform/aws-private-vpn-lab && tofu fmt -check && tofu init -backend=false && tofu validate)
   ```
3. Package release tarballs into `dist/` (all 9 Linux server/CLI binaries including `che-ssh-relay`, plus `che-ssh-auth-vX.Y.Z-windows-amd64.exe` and `SHA256SUMS`), commit, tag `vX.Y.Z`, create the GitHub Release, and run `rm -rf dist && make clean`.
