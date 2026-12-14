# Changelog

## v2.0.2 (2026-12-14)

Full Multi-Replica PostgreSQL 16 HA Control-Plane Parity, Sparse `ext4` CSI (`che-nfs-ext4`), Multi-IDE UX, Operational Resilience & `85%+` `-race` Coverage Gate:

- **16/16 Control-Plane Domains & Multi-Replica `che-console` State Backed by PostgreSQL 16 HA (`pkg/store`, `cmd/che-lifecycle-controller`, `cmd/che-console`)**: extended `che_kv_state` (`120ms` `PeekRevision` revision-cached sync + `CompareAndSwapJSON` HA retry across all stores + `che_audit_events` `QueryAudit`), `che_console_state` sync, and cross-replica `EventHub.AttachStore` SSE delta fan-out across active-active control-plane replicas.
- **Zero-Dependency Sparse `ext4` Disk-Image CSI (`cmd/che-nfs-ext4-csi`, `deploy/extensions/nfs-ext4-csi.yaml`)**: maps each workspace RWO PVC to a dedicated sparse `ext4` image on NFSv4 with atomic `<vol>.img.lock` + heartbeat leak protection, `e2fsck -p` crash recovery, `VolumeExpansion.ONLINE/OFFLINE` (`ControllerExpandVolume` + Kubelet `NodeExpandVolume` `losetup -c` + live `resize2fs`), and `VolumeContentSource` sparse PVC cloning.
- **Enterprise Workspace Capabilities, Security & Multi-IDE Workflow (`pkg/workspaces`, `cmd/che-console`, `docker/`)**: enforced server-side canonical `<username>-<uid>-<customtext>` workspace naming, added `+Disk` grow-only online PVC resize (`PATCH /v1/ws/<name>/storage`), template drift `Upgrade` (`POST /upgrade`), thin-clone `Clone` (`POST /clone`), `AES-256-GCM` `/secrets` (`GET/PUT/DELETE`), `/health` + `OOMKilled` leader notifications (`pkg/notify`), async `dotfiles_repo` & `post_start_script` hooks, per-UPN `POST /v1/ws` `429` rate limit, `2Gi` workspace memory floor, multi-window Native VS Code (`?windowId=_blank` + OpenSSH SFTP subsystem support), JetBrains Gateway IntelliJ (`jetbrains-gateway://`), modular workspace Dockerfiles (`java21`, `python`, `golang`, `node`, `intellij`), and self-service `/cli/install.sh` + `che-ssh-auth doctor`.
- **Production Operations, TLS, Telemetry & Agents (`pkg/autotls`, `deploy/monitoring/`, `.agents/`)**: added `--auto-tls` TLS 1.3 across `che-console`, `che-lifecycle-controller`, and `che-ssh-relay`, graceful `SIGTERM` drain, 32-worker batched in-pod heartbeat scraper (`RecordActivityBatch`), Prometheus `/metrics` (`che_http_requests_total`, latency histograms, `che_ssh_relay_active_tunnels`) + `PrometheusRule` & Grafana dashboard, `deploy/extensions/ha-resilience.yaml` PDBs/anti-affinity, `scripts/backup-restore-postgres.sh`, reusable `che-upstream-curator` agent + `che-upstream-sync` triage skill, and `>= 85.0%` offline `-race` coverage gate.
- **External Service Account Bearer Edge Passthrough (`che_sa_*`), Public MCP Endpoint & Port Share `/share/<id>/` Proxy**: `che-console` forwards cookie-less `Authorization: Bearer che_sa_*` requests on `/api/lifecycle/*` directly to `che-lifecycle-controller` (stripping client-supplied `X-Forwarded-*` / `X-Che-Role` / `X-Che-Internal-Token` headers while keeping `/v1/internal/*` locked strictly to `X-Che-Internal-Token`), publishes the external `${origin}/api/lifecycle/mcp` URL in `.vscode/mcp.json`, and mounts `/share/<id>/` on `che-console` with verified session identity propagation.
- **Runtime Governance & Cross-Domain Actuation**: fixed Group Modal `Allowed Restricted Templates` (`templates.Registry.UpdateAllowedGroups` in-place ACL mutation + group quota uncheck `DeleteGroupQuota`), wired live Kubernetes `ResourceQuota/user-storage-quota` reconciliation (`wsMgr.SyncUserResourceQuota`) on quota edits, actuated `Deployment Settings` (`StorageClass`, `SnapshotClass`, `DefaultIdleTimeout`, `MaxSessionLifetime`, `SCIMEnabled`, `DormancyReconciler`, and `GET /v1/internal/runtime-policy` hot-sync to `che-policy-webhook` & `che-copilot-egress-proxy`), purged deleted workspace heartbeats (`ctrl.RemoveWorkspace`, eliminating ghost `EXTERNAL` rows), wired automatic `insights.Store` & `auth.login.*` SIEM telemetry plus multi-instance `:18092` `che-ssh-relay` stats aggregation (`POST /v1/ssh-relay/report`), and added Microsoft Entra ID `/common/v2.0` & `/organizations/v2.0` `{tenantid}` OIDC discovery support.

## v2.0.1 (2026-12-12)

Full Security & Supply-Chain CVE Remediation Release (`0` OSV CVEs in `che-microk8s-extensions`, `29/29` Go `-race` packages, `79` hardened Kubernetes/policy manifests):

- **Supply-Chain & Container Base Image CVE Elimination**: upgraded Go toolchain & stdlib baseline to `go 1.26.12` (remediating 53 Go stdlib OSV advisories including `net/http` `CONNECT` desync, `crypto/x509` `excludedSubtrees`, `encoding/xml` & `encoding/asn1` recursion guards, and `httputil.ReverseProxy` trailer DoS) and `golang.org/x/crypto v0.59.0` (`0` OSV CVEs); digest-pinned `Dockerfile` stages (`golang:1.26.12-alpine3.25`, `alpine:3.25.0`, `gcr.io/distroless/static-debian12:nonroot@sha256:...`), added `che-console` & `che-ssh-relay` distroless runtime stages, upgraded workspace/sysctl `busybox` to `1.37.0` and `redis` to `7.4.9-alpine` (`--requirepass` + `NetworkPolicy`), added `deploy/extensions/postgres.yaml` (`postgres:16.16-alpine`), replaced mutable `:latest` tags with `:v2.0.1`, and added `.github/dependabot.yml` + `.github/workflows/{ci,security}.yml` (`govulncheck` + `trivy`). Companion repos `elazzi/che-operator` (`f94e196`) and `elazzi/che-dashboard` (`4b8a0c4`) also patched & pushed.
- **Control-Plane Internal API Auth (`X-Che-Internal-Token`), Proxy Header Trust & BOLA Hardening**: `che-lifecycle-controller` now defaults `--addr 127.0.0.1:8090` and enforces constant-time `X-Che-Internal-Token` (`CHE_INTERNAL_API_TOKEN`) or scoped `che_sa_*` bearer tokens; `che-console` disables `X-Forwarded-Email`/`X-Forwarded-Groups` trust by default (`--trust-forwarded-headers` + `--trusted-proxy-cidrs` + mandatory SCIM revocation check); strict owner/admin object-level authorization enforced across `pkg/workspaces`, `cmd/che-console/ide_proxy.go` (both HTTP and WebSocket paths with zero loopback fallback), `pkg/portshare`, `pkg/extauth`, `pkg/buildlog`, `pkg/mcpserver`, `/v1/bootstrap`, and `/v1/events/stream` SSE.
- **SSRF Guard (`pkg/netguard`) & SAML 2.0 XSW Elimination (`pkg/samlsp`)**: added DNS-pinning `pkg/netguard` blocking Cloud IMDS (`169.254.0.0/16`, `fd00:ec2::/32`, `fe80::/10`), private/loopback subnets, and control-plane loopback ports across OIDC, webhooks, port-share, SSH relay, and Copilot proxy; replaced SAML regex XMLDSig extraction with a single-pass `RawToken()` DOM verifier rejecting multiple `<Assertion>`/`<Signature>` elements, duplicate `ID`s, weak SHA-1, missing `<Conditions>`/`<AudienceRestriction>`/`Recipient`/`Destination`, and replayed Assertion `ID`s.
- **CSRF/CSWSH, XSS, `bcrypt` Auth, Browser Security Headers & Least-Privilege K8s RBAC**: added CSRF/CSWSH `Sec-Fetch-Site`/`Origin` enforcement, `POST /logout` `jti` revocation, security headers (`CSP`, `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `HSTS`), `bcrypt` password hashing + `/login` rate limiting (`429`), `DOM XSS` `jsArg` escaping & `HttpOnly`-only session handling (removing `session_token` from JSON/`sessionStorage`/`?_cs=`), per-namespace `<user>-<hash>-che` `RoleBinding` least-privilege K8s RBAC (`automountServiceAccountToken: false` on workspace pods), order-10 Calico `GlobalNetworkPolicy` Cloud IMDS egress block, and hardened `che-agent` / `che-ssh-auth` host-key & `force-command` enforcement.

## v2.0.0 (2026-12-12)

300-User × 50-Million-LOC Enterprise Scale Architecture (Phases 1–4):

- **Phase 1 (`P0-1` & `P0-2` — Multi-Node In-Pod Agents, Unique UIDs & 50M-LOC Pod Sizing)**: deterministic per-workspace kernel UID isolation (`WorkspaceUID` in `[100000, 599999]`) preventing Linux `fs.inotify.max_user_watches` exhaustion across pods on the same MicroK8s worker node, paired with `deploy/microk8s/99-che-50mloc-sysctl.yaml` (`4,194,304` watches); real Pod CPU/RAM sizing (`PodContainerResources`, `32–64 GiB` 50M-LOC presets, gated by `--lab-resource-cap` for small lab VMs); persistent `/projects`, `~/.vscode-server`, and `~/.cache` PVC subpaths; in-pod `<PodIP>:2222` / `<PodIP>:3100` (`--agent-execution-mode=in-pod`) routing; `O(1)` `GET /v1/ws/<name>`, cursor pagination (`?limit=50&cursor=...`), and `O(1)` 5s-cached per-pod `ide_proxy.go` routing.
- **Phase 2 (`P0-3` — Dell PowerStore Thin-Clone Prebuilds & 50M-LOC Git Scalar/FSMonitor Bootstrap)**: bounded multi-clone reference-counted `GoldenSnapshot` leasing (`MaxClones: 32` per snapshot across rotated golden lineages for 300+ users), automatic cross-namespace `VolumeSnapshotContent` + `<user>-che` `VolumeSnapshot` + `pvc.spec.dataSource` provisioning on `POST /v1/ws`, and `pkg/agent.BootstrapMonorepoWorkspace` seeding `feature.manyFiles=true`, `core.fsmonitor=true`, and `.vscode/settings.json` watcher exclusions.
- **Phase 3 (`P0-4` — PostgreSQL HA State Store, Distributed Leader Leases & Batched `/v1/bootstrap` + SSE)**: `pkg/store` dual-backend HA datastore (`--database-mode postgres --database-url ...` with fail-closed startup, connection pooling, optimistic `CompareAndSwapJSON` revisions, and `che_leader_leases` single-leader autostop election across `3+` replicas; `--database-mode file` zero-setup default); single-call role-scoped `GET /v1/bootstrap` + non-blocking `GET /v1/events/stream` SSE delta fan-out wired into `che-console` (`EventSource`).
- **Phase 4 (`P1-5` — Direct BGP SSH Fast-Path, Stateless `che-ssh-relay`, Pooled Copilot Proxy & 300-User Benchmark)**: `che-ssh-auth stdio --auto-direct` 300ms Calico BGP direct `PodIP:2222` fast-path with automatic HTTP Upgrade relay fallback, standalone 3-replica stateless `cmd/che-ssh-relay` (`deploy/extensions/ssh-relay.yaml`), `64 KiB` `sync.Pool` buffers + 3-replica `PodDisruptionBudget` on `che-copilot-egress-proxy`, `O(1)` cluster-wide `deploy/networking/calico-global-workspace-netpol.yaml`, `deploy/microk8s/external-etcd-ha.md`, and `pkg/scalebench` 300-concurrent-developer `-race` benchmark suite.

## v1.6.0 (2026-12-12)

Dedicated Per-Workspace Kubernetes Volumes, Per-User Namespace `ResourceQuota`, Stopped Storage Accounting & Individual User Quota Overrides:

- **Per-User Kubernetes Namespace, `ResourceQuota` & Dedicated `PersistentVolumeClaim` Provisioner (`pkg/workspaces/k8s_storage.go`)**: creating a workspace (`POST /v1/ws`) now automatically provisions the user's isolated `<user>-che` Namespace (`PodSecurity=restricted`), upserts a Kubernetes `ResourceQuota` (`user-storage-quota` enforcing `requests.storage`, `persistentvolumeclaims`, `limits.cpu`, `limits.memory`), creates a dedicated `ReadWriteOnce` `PersistentVolumeClaim` (`ws-<name>-pvc` on `powerstore-ext4` or `microk8s-hostpath`), and mounts it into an isolated non-root workspace Pod (`ws-<name>`). Stopping a workspace terminates only the Pod while retaining the dedicated PVC on disk; deleting removes both Pod and PVC.
- **Persistent Storage Quota Accounting While Stopped (`pkg/quotas`)**: added `SuspendCompute()` so stopping a workspace releases CPU & RAM immediately while keeping its dedicated `StorageGiB` and PVC slot counted against `MaxStorageGiB` until `Delete()`.
- **Per-User Individual Quota Overrides (`GET/POST/DELETE /v1/quotas/users` & `GET /v1/quotas/usage` + Admin UI)**: admins can override storage/compute quotas per individual user UPN (synced to `<user>-che` `ResourceQuota`), and developers see a live personal dedicated-PVC & storage quota meter on Workspaces.

## v1.5.0 (2026-12-12)

Corporate Readiness Pre-GA Hardening Release (closing P0–P2 audit findings):

- **P0-1 — Authenticated Browser IDE Reverse Proxy (`/ide/<workspace>/`)**: `che-console` now gates OpenVSCode Server behind session authentication and workspace-owner / Platform Admin RBAC (`cmd/che-console/ide_proxy.go`), forwarding HTTP + WebSocket traffic to loopback `127.0.0.1:13100` so Browser VS Code never binds unauthenticated on VPC interfaces.
- **P1-1 — Default-Deny Unlabeled `DevWorkspace` CRs**: `che-policy-webhook` now defaults `--require-catalog-template=true` (`WithRequireCatalogTemplate`) and recognizes `che.microk8s.io/template`, rejecting unlabeled or unknown templates with `403 Forbidden` + SIEM audit events.
- **P1-2 — OIDC PKCE (`S256`), TLS 1.3, `Secure` Cookies & Immediate SCIM Session Revocation**: added RFC 7636 PKCE (`code_challenge` / `code_verifier`) on OIDC login/callback, TLS 1.3 (`--tls-cert` / `--tls-key`) on `che-console` and `che-lifecycle-controller`, automatic `Secure` cookies over HTTPS, and instant active-session revocation via `GET /v1/scim/revoked` + `POST /admin/revoke-user` whenever SCIM or an admin deactivates an account.
- **P2-1 — SSH Relay Edge Bearer Token Verification**: added `Relay.SetTokenValidator` (`--relay-token` + active `che_sa_*` Service Account token support and `CHE_SSH_RELAY_TOKEN` in `che-ssh-auth stdio`) rejecting unauthorized HTTP `101 Upgrade: che-ssh-relay` attempts with `401 Unauthorized` prior to TCP dial.
- **P2-2 — Persistent Build Logs**: added atomic disk persistence (`buildlogs.json`) to `pkg/buildlog` alongside persisted SSH connection logs in `enterprise.json`.

## v1.4.0 (2026-12-12)

Enterprise capabilities inherited from `elazzi/rsTerminal` and `elazzi/cube0ps`:

- **SAML 2.0 Enterprise Service Provider (`pkg/samlsp`, `cmd/che-console/saml.go`)**: zero-dependency SP Metadata XML (`GET /auth/saml/metadata`), HTTP-Redirect `AuthnRequest` (`GET /auth/saml/login`) with 5-minute `InResponseTo` replay protection, HTTP-POST ACS validation (`POST /auth/saml/acs`) with RSA-SHA256/SHA1 XMLDSig verification against IdP X.509 certificates, JIT auto-create users, AES-256-GCM encrypted `saml.enc` persistence, Admin UI configuration card, and **"Sign in with SAML 2.0 SSO"** button on `/login`.
- **Enterprise Groups & Teams Management (`pkg/groups` + Admin UI)**: persistent `groups.json` CRUD (`/v1/groups`, `/v1/groups/<id>/members`) with `Member` & `Leader` roles, plus idempotent IdP group-to-team auto-sync (`POST /v1/groups/sync`) triggered automatically on SAML 2.0 and OIDC logins.
- **High-Throughput SSH & Terminal Transport (`pkg/sshrelay`, `pkg/agent`, `cmd/che-ssh-auth`)**: `TCP_NODELAY` + 15s keepalive on all relay, agent, and `che-ssh-auth stdio` sockets, `64 KiB` pooled copy buffers (`sync.Pool` / `io.CopyBuffer`), live `GET /v1/ssh-relay/stats` telemetry in **Audit & Sessions**, and loopback throughput probe (`TestSSHRelay_LoopbackThroughputProbe`).

## v1.3.0 (2026-12-12)

Enterprise Cloud Console redesign (`cmd/che-console`) — left-sidebar navigation, single-line top bar, and a refined enterprise visual language, plus 7 UI inconsistency fixes:

- **Enterprise Cloud Console Sidebar Redesign:** Admin tabs (Workspaces, Templates, Insights, Audit & Sessions, Quotas & SCIM, Deployment Settings) moved into a clean left sidebar with a single-line top bar; no multi-line nav/button wrapping at 1440x960 or 1024x768.
- **UI Inconsistency Fixes:**
  1. **Duplicate Workspace Rows:** heartbeat and managed records for the same workspace are de-duplicated, so rows and the KPI count are accurate.
  2. **Duplicate OIDC Forms:** a single Entra ID OIDC configuration form in Deployment Settings (all `#oidc-*` element IDs preserved).
  3. **Appearance Banner Not Pre-Populated:** the Appearance card loads the saved announcement banner and populates `#app-banner` on load.
  4. **White-Label Login:** `/login` shows the configured Appearance org title (fallback "Eclipse Che Enterprise"), a polished card with an Entra ID SSO button, and a clean "or sign in with local credentials" divider.
  5. **Stale Version Badge:** the hardcoded "MicroK8s v1.0.0" badge is replaced by the dynamic version (`v1.3.0`, exposed via `/healthz` and `/auth/me`).
  6. **Cramped Controls & Empty States:** `white-space: nowrap; flex-shrink: 0` on Mint Token and all action buttons; aligned inputs/selects/buttons in Service Accounts, Custom Roles, Users, and Prebuilds; muted empty-state rows for SSH Connection Log, Port Shares, Audit Events, Prebuilds, and Service Accounts.
  7. **Enterprise Visual Elevation:** refined typography hierarchy, subtle borders, card elevation, KPI cards with accent borders, status indicator dots, dark-mode scrollbars, focus rings, and consistent modal/drawer spacing.
- **Dashboard Parity Panels (`che-dashboard`):** `EnterpriseParityPanels.tsx` (Quotas, Insights, Port Share modal, Build Log drawer) adopts the same design language: card styling, empty states, no-wrap buttons, visibility status badges, and consistent modal/drawer headers.
- **Helm Chart:** `che-microk8s-extensions` chart `version` / `appVersion` bumped to `1.3.0`.

## v1.2.0 (2026-12-12)

Full standalone Microsoft Entra ID OIDC Authorization Code flow & Admin SSO UI (`cmd/che-console`):

- **Complete OIDC SSO Implementation (`cmd/che-console/oidc.go`):**
  - Hot-reloadable Admin UI & API (`/admin/oidc`, persisted AES-256-GCM encrypted in `oidc.enc` via `--oidc-file`), live `.well-known/openid-configuration` + JWKS tester (`POST /admin/oidc/test`), `"Sign in with Microsoft Entra ID"` button on `/login`, CSRF `state`-protected `/auth/oidc/login` → `/auth/oidc/callback`, RS256 `id_token` JWKS verification (`pkg/sshca.OIDCVerifier`), and automatic Entra group → `admin`/`user` role mapping.
  - Verified end-to-end in `cmd/che-console/oidc_test.go` against a live RS256 OIDC Identity Provider (including CSRF state rejection).

## v1.1.0 (2026-12-12)

Full Platform Administration Suite for `che-admins`:

- **User & Account Management (`/admin/users`, `--users-file`):** Admin-only create, update Entra groups, enable/disable, and delete users with atomic `users.json` persistence and immediate login enforcement.
- **Full Admin Controls in Console UI:**
  - **Admin: Deployment Settings** (`GET/PUT /v1/deployment-settings`)
  - **Custom Role Creation** (`POST /v1/roles`), **Service Account Revocation** (`DELETE /v1/service-accounts`), **PowerStore Prebuild Snapshot Registration** (`POST /v1/prebuilds`), and **Port Share Revocation** (`DELETE /v1/shares`).

## v1.0.0 (2026-12-12)

**100% Clean-Room EPL-2.0 Enterprise CDE Release for Ubuntu MicroK8s** — closing the final 6 enterprise entitlements:

- **Custom RBAC Roles & Role Assignments (`pkg/enterprise`):** `GET/POST /v1/roles`, `GET/POST /v1/role-assignments` (`platform-admin`, `template-admin`, `auditor`).
- **Service Accounts & Revocable Scoped API Tokens (`pkg/enterprise`):** `GET/POST/DELETE /v1/service-accounts` minting SHA-256-hashed `che_sa_*` tokens.
- **Per-Session SSH Connection Log (`pkg/enterprise` + `pkg/sshrelay`):** automatic tunnel-close recording of `duration_sec`, `bytes_in`, `bytes_out`, and `source_ip` (`GET /v1/connections`).
- **White-Label Appearance & Announcement Banners (`pkg/enterprise` + `che-console`):** `GET/PUT /v1/appearance` rendered live across the Console.
- **Workspace Batch Actions (`pkg/workspaces` + `che-console`):** `POST /v1/ws/batch` + row checkboxes for **Batch Start / Stop / Delete**.
- **AES-256-GCM Encrypted External Auth Token Persistence (`pkg/extauth`):** encrypted at rest in `extauth.enc`.

## v0.13.0 (2026-12-12)

Strict Admin Panel vs. User Panel RBAC separation (`cmd/che-console`):

- **Server-Side Admin RBAC Enforcement (`cmd/che-console/auth.go`):**
  - Maps Entra ID `--admin-groups` (default `che-admins`) to `role: "admin"` and all other users to `role: "user"`.
  - Rejects non-admin API calls with `HTTP 403 Forbidden` on `/v1/audit`, `/v1/quotas`, `/v1/notifications/*`, `/v1/insights/*`, `/scim/v2/*`, and mutating `/v1/templates/*` & `/v1/prebuilds` endpoints.
- **Role-Scoped UI (`cmd/che-console/ui/index.html`):**
  - **Admin Panel (`ADMIN PANEL` badge):** full access to all users' workspaces, template publishing/promotion, FinOps Insights, SIEM Audit Logs, Entra Quotas, Notifications, and SCIM 2.0 Directory.
  - **User Panel (`USER PANEL` badge):** hides all Admin tabs & template publish forms, scopes Workspaces strictly to the logged-in user's own workspaces, and filters Templates strictly to the user's authorized Entra ID groups.

## v0.12.0 (2026-12-12)

Full end-to-end Workspace Creation, Start, Stop, and Delete lifecycle (`pkg/workspaces` + `che-console` UI):

- **Live Workspace Provisioner (`pkg/workspaces`):**
  - Enforces Entra ID group template ACLs (`403` for unauthorized groups) and per-group resource quotas (`403` when over budget), creates isolated persistent `/projects` folders with starter code, spawns a dedicated `che-agent` SSH server per workspace, registers `che.<name>` automatically in `sshrelay`, logs build events, and emits SIEM audit records (`GET/POST /v1/ws`, `POST /v1/ws/<name>/{start,stop}`, `DELETE /v1/ws/<name>`).
- **Enterprise Console UI (`cmd/che-console`):**
  - Added **`+ Create Workspace`** modal (live template catalog dropdown + curated preset picker) and per-workspace **`Open in VS Code`** (`che.<name>`), **`Open in Browser`**, **`Logs`**, **`Start`**, **`Stop`**, and **`Delete`** controls.

## v0.11.0 (2026-12-12)

Mandatory authentication gate for the Enterprise Developer Console (`cmd/che-console`):

- **Console Authentication & Session Security (`cmd/che-console/auth.go`):**
  - Enforces authentication by default (`--require-auth=true`): unauthenticated browser hits redirect (`302`) to `/login`, and unauthenticated `/api/*` calls return `401 Unauthorized`.
  - Issues HMAC-SHA256 signed `HttpOnly; SameSite=Lax` session cookies (8h TTL), trusts Entra ID `oauth2-proxy` headers (`X-Forwarded-Email`, `X-Forwarded-Groups`) behind MicroK8s Ingress, propagates verified identity downstream, and adds `/auth/me` + `/logout` **Sign Out** button.

## v0.10.0 (2026-12-12)

Enterprise zero-config wildcard SSH (`Host che.*`) & authenticated HTTP Upgrade socket relay:

- **Authenticated SSH Socket Relay (`pkg/sshrelay`):**
  - Clean-room workspace SSH endpoint directory (`POST /v1/ssh-endpoints`, `GET /v1/ssh-endpoints/<ws>`, persisted in `ssh_endpoints.json`) and raw TCP HTTP `101 Switching Protocols` (`Upgrade: che-ssh-relay`) tunnel at `/v1/ssh-relay/<ws>` in `che-lifecycle-controller`.
- **Zero-Config Wildcard `ProxyCommand` (`cmd/che-ssh-auth`):**
  - Added `che-ssh-auth config-ssh --wildcard --lifecycle-url <url> [--relay]` writing a single `Host che.*` block with `ProxyCommand che-ssh-auth stdio ... %n`.
  - Supports both **authenticated relay socket** (`--relay=true`, default — zero direct pod SSH port exposure required) and **dynamic routable IPv4 direct dial** (`--relay=false`).

## v0.9.0 (2026-12-12)

Full Enterprise Developer Console (`cmd/che-console`):

- **Clean-Room EPL-2.0 Enterprise Developer Console (`cmd/che-console`):**
  - Single-binary embedded dark-slate SPA + reverse proxy (`che-console`, ~8 MiB RAM) covering all 5 top-level Enterprise CDE views backed live by `che-lifecycle-controller` and `che-agent`:
    1. **Workspaces:** live CPU/RAM/Load telemetry pills, Outdated Template Version banner, `Open in Windows VS Code` (primary) + `Open in Browser`, interactive **Port Share Modal** (`POST /v1/shares`), and **Build Log Drawer** (`/v1/builds/logs` + SSE).
    2. **Templates & Presets:** immutable version publish/promote UI with curated preset chips (`standard-4cpu`, `large-16cpu`).
    3. **Deployment Insights & MCP:** FinOps KPIs, adoption progress bars, `.vscode/mcp.json` snippet, and live listing of all **10 MCP tools**.
    4. **SIEM Audit Explorer:** live filterable audit log stream (`/v1/audit`).
    5. **Entra Quotas, Notifications & SCIM 2.0:** inline Entra group quota editor, live notification tester, and SCIM 2.0 Users & Groups tables.

## v0.8.0 (2026-12-11)

Azure Entra ID SCIM 2.0 automatic user/group provisioning and GitHub Enterprise-only external Git credential brokering:

- **Azure Entra ID SCIM 2.0 Provisioning (`pkg/scim`):**
  - Clean-room RFC 7643 / 7644 `/scim/v2/Users` & `/scim/v2/Groups` receiver with constant-time bearer token auth (`SCIM_BEARER_TOKEN`), automatic `scim.user.deprovisioned` SIEM audit hook on user deactivation/deletion, persistent `scim.json`, and MCP tool `che_scim_groups` (**10 MCP tools total**).
- **GitHub Enterprise External Auth Credential Broker (`pkg/extauth`):**
  - Short-lived workspace Git credential endpoint (`POST /v1/extauth/tokens`, `GET /v1/extauth/git-credential`) permitting `*.ghe.com` enterprise hosts and returning `HTTP 403` for personal `github.com`.
- **Live Verification (`scripts/deploy-local.sh`):**
  - Added Stage `[10]` proving live SCIM 2.0 user/group sync + `scim.json` persistence and GitHub Enterprise-only (`200` on `corp.ghe.com` vs `403` on `github.com`) credential brokering.

## v0.7.0 (2026-12-11)

Deployment usage & FinOps analytics capstone completing the full Enterprise CDE feature matrix for Ubuntu MicroK8s:

- **Deployment Usage & FinOps Insights (`pkg/insights`):**
  - Clean-room analytics store tracking active users, active minutes, Windows VS Code SSH vs browser `che-code` IDE mix, GitHub Copilot Enterprise sessions, and Dell PowerStore prebuild hits (`POST /v1/insights/record`, `GET /v1/insights/summary`, persistent `insights.json`, plus MCP tool `che_usage_insights` — **9 live MCP tools total**).
- **CLI Parity (`cmd/che-ssh-auth`):**
  - Added `che-ssh-auth insights --lifecycle-url <url>` (12-subcommand unified CLI for Linux and Windows `.exe`).
- **Live Verification (`scripts/deploy-local.sh`):**
  - Added Stage `[9]` verifying live insights recording, CLI reporting, and `insights.json` persistence on disk.

## v0.6.0 (2026-12-11)

Enterprise Entra ID multi-tenant quotas, webhook/Teams/Slack notifications, and PowerStore PVC persistence for control-plane state:

- **Per-Entra-Group Workspace & Resource Quotas (`pkg/quotas`):**
  - Clean-room enforcement of `max_workspaces`, `max_cpu`, `max_memory_gib`, and `max_storage_gib` (Dell PowerStore PVC GiB) per Azure Entra ID group (`GET/POST /v1/quotas`, `POST /v1/quotas/check`, persistent `quotas.json`, plus MCP tool `che_quota_status` — 8 MCP tools total).
- **Enterprise Notification Engine (`pkg/notify`):**
  - Clean-room Webhook / Microsoft Teams / Slack JSON notification dispatcher (`NOTIFY_WEBHOOK_URL`, `POST /v1/notifications/test`, `GET /v1/notifications/history`).
- **CLI Parity (`cmd/che-ssh-auth` — Windows `.exe` & Linux):**
  - Added `che-ssh-auth quotas <list|set>` and `che-ssh-auth notify test`.
- **MicroK8s Production Persistence (`deploy/extensions/lifecycle-controller.yaml`):**
  - Added `powerstore-ext4` `PersistentVolumeClaim` (`che-lifecycle-state`, 2Gi) mounted at `LIFECYCLE_STATE_DIR=/var/lib/che-lifecycle` for `templates.json`, `shares.json`, and `quotas.json`.

## v0.5.0 (2026-12-11)

Persistent control-plane state, live build log streaming, full single-CLI parity, and dashboard parity helpers:

- **Workspace Build & Startup-Script Log Streaming (`pkg/buildlog`):**
  - Clean-room bounded per-workspace log store with REST append/query (`POST /v1/builds/log`, `GET /v1/builds/logs?workspace=...`) and live Server-Sent Events streaming (`GET /v1/builds/stream?workspace=...`), plus MCP tool `che_build_logs` (7 MCP tools total).
- **Persistent Controller State (`--state-dir`):**
  - Atomic JSON persistence for immutable `templates.json` (`pkg/templates`) and `shares.json` (`pkg/portshare`) across `che-lifecycle-controller` restarts (local disk or Kubernetes PVC/ConfigMap mount).
- **Full Single-CLI Parity (`cmd/che-ssh-auth` — Windows `.exe` & Linux):**
  - Added `che-ssh-auth list`, `che-ssh-auth templates <list|push|promote>`, `che-ssh-auth shares <list|create|delete>`, `che-ssh-auth logs`, and `che-ssh-auth ssh <workspace>`.
- **Dashboard Parity (`elazzi/che-dashboard`):**
  - Added clean-room EPL-2.0 `workspaceParityHelpers.ts` for Outdated Template Version banners, curated Preset selection, Entra port-share URLs, and one-click Native Windows VS Code `.vscode/mcp.json` generation.

## v0.4.0 (2026-12-11)

Full Enterprise clean-room EPL-2.0 feature expansion for Ubuntu MicroK8s:

- **Immutable Template Versioning & Curated Presets (`pkg/templates`):**
  - Immutable `TemplateVersion` publishing, active-version promotion, outdated-workspace detection, and curated `Preset` parameter resolution (`GET /v1/templates`, `POST /v1/templates/publish`, `POST /v1/templates/promote`, `GET /v1/templates/versions`), mounted live in `che-lifecycle-controller`.
- **DAG Startup Scripts & Live Workspace Telemetry (`pkg/agent/scripts_telemetry.go`):**
  - Topological DAG startup script runner with cycle detection, timeouts, and `start_blocks_login` readiness gating before opening SSH (`--startup-scripts-file`).
  - Live container CPU/load/memory & TCP port health telemetry (`GET /telemetry` and `GET /scripts/status` in `che-agent`).
- **Workspace App/Port Sharing with Entra ID ACLs (`pkg/portshare`):**
  - Clean-room share grant manager (`GET/POST/DELETE /v1/shares`) and reverse HTTP proxy (`/share/<id>/...`) enforcing `owner`, `group` (Azure Entra ID group membership), and `authenticated` visibility with SIEM audit logging.
- **GitHub Copilot Enterprise Agent Mode MCP Server (`pkg/mcpserver`):**
  - Streamable HTTP JSON-RPC 2.0 MCP endpoint (`POST /mcp` on `che-lifecycle-controller`) exposing `che_list_templates`, `che_template_versions`, `che_workspace_status`, `che_prebuild_status`, `che_list_shares`, and `che_audit_recent` directly to Native Windows VS Code Copilot Enterprise Agent Mode.
- **Cross-Platform CLI Parity (`cmd/che-ssh-auth` — Windows `.exe` & Linux):**
  - Added `che-ssh-auth port-forward -L <local>:<remote>` (multi-port TCP forwarding over Entra-cert SSH `direct-tcpip`, matching `enterprise CDE port-forward`).
  - Added `che-ssh-auth stat --agent-url <url>` (live workspace CPU/RAM/load/endpoint health readout, matching `enterprise CDE stat`).

## v0.3.0 (2026-12-10)

Complete Phase 1–4 production release for Ubuntu MicroK8s:

- **Phase 4 FinOps & PowerStore Prebuilds:**
  - Two-stage dormancy reconciler (`pkg/lifecycle/dormancy.go`) with pre-delete Dell PowerStore CSI `VolumeSnapshot` backup and `workspace.dormant` / `workspace.autodelete` audit logging.
  - Dell PowerStore CSI `VolumeSnapshot` warm prebuild pool (`pkg/prebuild/pool.go`), mounted directly into `che-lifecycle-controller` at `GET/POST /v1/prebuilds` and `POST /v1/prebuilds/claim` with atomic claim guarantees and thin-clone PVC generation.
- **Enterprise Operations & Hardening:**
  - Grafana Dashboard JSON (`deploy/monitoring/grafana-dashboard-che-microk8s.json`) + `PrometheusRule` alerts (`deploy/monitoring/prometheus-rules.yaml` and Helm chart parity).
  - Zero-downtime TLS & SSH CA rotation script (`scripts/rotate-certs.sh`), post-deploy live cluster verification (`scripts/verify-live-cluster.sh`), and Day-2 Operations Runbook (`docs/RUNBOOK.md`).
  - Azure sovereign cloud (`ENTRA_AUTH_BASE_URL`) device-code support + live device-code & ConfigMap hot-reload tests.

## v0.2.0 (2026-12-10)

Production operational hardening, Helm chart completion, and observability release:

- **Complete Standalone Helm Chart (`charts/che-microk8s-extensions/`):** All 5 cluster services (`che-policy-webhook`, `che-ssh-ca`, `che-copilot-egress-proxy`, `che-lifecycle-controller`, `che-pod-sync`), Services, RBAC, Mutating/Validating WebhookConfigurations, optional Prometheus `ServiceMonitor`, and post-install `NOTES.txt`.
- **Live Prometheus `/metrics` Instrumentation (`pkg/metrics`):** Zero-dependency Prometheus `0.0.4` exposition wired across all 5 cluster services (`che_policy_admissions_total`, `che_copilot_egress_total`, `che_ssh_ca_sign_requests_total`, `che_lifecycle_workspaces_tracked`, `che_podsync_workspaces_synced`) and verified live in `pkg/e2e`.
- **Cluster Automation & Diagnostics:**
  - Single-file production config renderer (`scripts/render-cluster-config.sh` + `deploy/config.env.example`).
  - CoreDNS workspace zone (`deploy/networking/coredns-workspace-zone.yaml`) and Kyverno automatic Zero-Trust `NetworkPolicy` generator (`deploy/networking/kyverno-workspace-netpol-policy.yaml`).
  - Ubuntu MicroK8s pre-flight doctor (`scripts/microk8s-preflight.sh`) and container/Windows release builder (`scripts/build-push-images.sh`).

## v0.1.0 (2026-12-10)

Initial clean-room EPL-2.0 release of Eclipse Che extensions tailored for **Ubuntu MicroK8s**:

- **Native Routable IPv4 SSH & Dual VS Code (`che-ssh-ca`, `che-agent`, `che-ssh-auth`):**
  - Pure-stdlib Azure Entra ID RS256 JWKS verifier and Ed25519 OpenSSH User Certificate Authority (`8h` TTL).
  - Single-binary `che-agent` embedded RFC 4251–4254 OpenSSH server (`ssh.CertChecker`, `exec`, `shell`, `sftp`, `direct-tcpip`) with backward-compatible `che-code` `/activity/tick`.
  - Cross-compiled `che-ssh-auth.exe` (`windows/amd64`) for Native Microsoft VS Code Remote-SSH on Windows alongside browser `che-code`.
- **Entra ID Group Template RBAC & GitHub Copilot Enterprise-Only AI RBAC (`che-policy-webhook`, `che-copilot-egress-proxy`):**
  - Kubernetes `admission.k8s.io/v1` Validating & Mutating webhook enforcing `rbac.che.eclipse.org/allowed-entra-groups`, typed Devfile parameters, anti-spoofing HMAC stamps, and BYO AI key blocking.
  - L7 HTTP/HTTPS `CONNECT` egress proxy permitting GitHub Copilot Enterprise endpoints only and rejecting third-party AI APIs and personal `github.com` with pod-IP-attributed JSONL audit logs.
- **Server-Side Lifecycle & Pod-IP Synchronization (`che-lifecycle-controller`, `che-pod-sync`, `pkg/audit`):**
  - Activity-aware autostop covering both SSH and browser sessions, hard compliance `MaxDeadline`, cron autostart, and SIEM JSONL audit sink.
  - Dynamic Calico BGP / Multus routable IPv4 discovery patching `DevWorkspace` SSH annotations (`ssh.che.eclipse.org/*`), updating CoreDNS hosts (`che-ws-dns-hosts`), and syncing `che-copilot-egress-proxy` pod identities.
- **Deployment & Automation:**
  - Full Kustomize bundle (`deploy/`), Helm chart (`charts/che-microk8s-extensions/`), single-file cluster config renderer (`scripts/render-cluster-config.sh`), Kyverno automatic Zero-Trust `NetworkPolicy`, Dell PowerStore CSI storage & snapshot helpers, and cross-service `-race` E2E test suite (`pkg/e2e`).
