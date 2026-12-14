# Eclipse Che Enterprise Extensions — Agent Context (`AGENTS.md`)

This file is the canonical project map and engineering contract for **`elazzi/che-microk8s-extensions`**.
Read [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md) first for the one-page current-state contract separating live-verified capabilities from open physical hardware and owner gates, and [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) / [docs/TERRAFORM_AWS_LAB.md](docs/TERRAFORM_AWS_LAB.md) for deployment topologies.
Source files, `go.mod`, `Makefile`, `terraform/aws-private-vpn-lab/`, and `charts/che-microk8s-extensions/Chart.yaml` take precedence over prose.

---

## Golden Rules

1. **Strict Clean-Room `EPL-2.0` License Firewall:** Every source file, script, Terraform `.tf`/`.tftpl`, HTML/SVG asset, and manifest must remain 100% clean-room `EPL-2.0` (`SPDX-License-Identifier: EPL-2.0`). Never copy, translate, or vendor AGPL code from external AGPL repositories or any copyleft-incompatible repository.
2. **Minimal, Zero-CVE Dependency Surface:** Keep `go.mod` (`go 1.26.12`) limited to `golang.org/x/crypto` (`v0.59.0+`), `golang.org/x/sys` (`v0.50.0+`), `go.yaml.in/yaml/v3`, and pure-Go `github.com/lib/pq` (PostgreSQL HA driver) plus the Go standard library (`net/http`, `database/sql`, `crypto/*`, `encoding/*`) so air-gapped offline builds (`GOPROXY=off`) always succeed with `0` OSV CVEs.
3. **Never Leak Secrets or Credentials:** Never write AWS access keys, Terraform `*.tfstate` / `generated/*`, PostgreSQL passwords, `CHE_INTERNAL_API_TOKEN`, `POLICY_STAMP_SECRET`, Entra client secrets, `SCIM_BEARER_TOKEN`, `CHE_SSH_RELAY_TOKEN`, SSH private keys, `.signing.key`, `.extauth.key`, or session cookies into Git, `ps` `argv` flags, logs, URL query parameters, or Markdown docs. Store runtime secrets with `0600` permissions.
4. **Check Matching `.agents/skills/che-*` Before Modifying Subsystems:**
   - Architecture, internal API auth, SSE/bootstrap & release flow: [.agents/skills/che-enterprise-architecture/SKILL.md](.agents/skills/che-enterprise-architecture/SKILL.md)
   - OIDC, SAML 2.0 (XSW-safe), SCIM 2.0, `netguard` SSRF, Groups, Policy Webhook & Copilot RBAC: [.agents/skills/che-identity-and-rbac/SKILL.md](.agents/skills/che-identity-and-rbac/SKILL.md)
   - Per-user `<user>-<hash>-che` K8s PVCs, unique UIDs, PowerStore thin-clones, SSH CA/Relay & `/ide/<ws>/` proxy: [.agents/skills/che-storage-ssh-and-ide/SKILL.md](.agents/skills/che-storage-ssh-and-ide/SKILL.md)
   - Reproducible Terraform/OpenTofu AWS Private VPN + MicroK8s lab & live verification: [.agents/skills/che-aws-vpn-lab-and-verification/SKILL.md](.agents/skills/che-aws-vpn-lab-and-verification/SKILL.md)
5. **Race-Test & Validate Offline Before Every Commit/Release:** Run `GOPROXY=off make check` (`go vet ./...`, `39/39` `go test -race ./...`, `python3 scripts/validate-manifests.py deploy`), `GOPROXY=off make coverage-gate`, `tofu fmt -check && tofu validate` when touching `terraform/`, and `make clean` before committing.

---

## Project Overview & Baseline

| Item | Value (`2026-12-13`) |
| :--- | :--- |
| **Remote** | `https://github.com/elazzi/che-microk8s-extensions.git` (`main`) |
| **Release Baseline** | `v2.0.2` (Chart `2.0.2`, `consoleVersion = "v2.0.2"`, 400-Session HA + 50M-LOC Scale + Zero-Trust Security + Sparse `ext4` CSI) |
| **Go Binaries (`cmd/`)** | 11 (`che-agent`, `che-console`, `che-copilot-egress-proxy`, `che-lifecycle-controller`, `che-local-oidc`, `che-nfs-ext4-csi`, `che-pod-sync`, `che-policy-webhook`, `che-ssh-auth` + `.exe`, `che-ssh-ca`, `che-ssh-relay`) |
| **Go Packages** | 39 (`39/39` packages pass `GOPROXY=off go test -race ./...`, `>= 85.0%` coverage gate, `0` OSV CVEs) |
| **Workspace Images** | `Dockerfile.workspace` + `docker/Dockerfile.workspace.{java21,python,golang,node,intellij}` built via `scripts/build-workspace-images.sh` (Ubuntu 24.04, OpenVSCode Server `v1.95.3`, `openssh-sftp-server`, `chmod 0666 /etc/passwd`, `che-agent`) |
| **Terraform IaC** | `terraform/aws-private-vpn-lab/` (Multi-node MicroK8s + 100 GiB gp3 NFSv4 + Client VPN, verified `8/8` `verify-lab.sh` + 400-session load + 3-user Chrome CDP; currently torn down `\$0/hr`) |
| **Companion Repos (`elazzi/*`)** | `che-dashboard` (`4b8a0c4`), `che-operator` (`f94e196`), `devworkspace-operator`, `che` (`ebc4432`) |

---

## Source Map

### Binaries (`cmd/`)

| Binary | Responsibility |
| :--- | :--- |
| `cmd/che-console/` | Enterprise Portal (`:18088` / `--auto-tls` TLS 1.3 + `SIGTERM` drain), `bcrypt` local/SCIM auth + `/login` rate limiting + CSRF/CSWSH + CSP/HSTS/nosniff headers (`auth.go`), Entra ID OIDC + PKCE `S256` + `nonce` (`oidc.go`), XSW-hardened SAML 2.0 SP (`saml.go`), self-service `/cli/` installer (`cli_install.go`: `install.sh`, `install.ps1`, `SHA256SUMS`, `localServerDownload: always`), pooled `512`-conn HTTP+WS owner-checked `/ide/<workspace>/` Browser IDE proxy (`ide_proxy.go`), multi-window VS Code (`?windowId=_blank`), IntelliJ Gateway, `+Disk` PVC resize, `Clone`, `Env` secrets, conditional `Upgrade` drift action, dotfiles/post-start UI, guided 3-step Template Builder + inline User Directory + Security Posture Scorecard SPA (`ui/index.html`). |
| `cmd/che-lifecycle-controller/` | Control-plane API (default `127.0.0.1:8090`, `--auto-tls` TLS 1.3, gated by `X-Che-Internal-Token` or scoped `che_sa_*`): workspace CRUD with server-enforced `<username>-<uid>-<customtext>` naming, per-UPN `POST /v1/ws` `429` rate limiter, K8s PVC (with grow-only `PATCH /v1/ws/<name>/storage` + PVC `Clone` + `UpgradeTemplate`) + per-namespace `RoleBinding` + `NetworkPolicy/che-workspace-isolation` provisioner, AES-256-GCM per-workspace env secrets (`GET/PUT/DELETE /v1/ws/<name>/secrets` persisted under `"workspace_secrets"`), `GET /v1/ws/<name>/health` + leader `OOMKilled`/restart webhook alerting, OCI image registry allowlist, Port-Share visibility ceiling + live PodIP resolution, `POST /v1/ws/stop-by-owner` kill-switch, 32-worker batched in-pod heartbeat scraper (`RecordActivityBatch`), Prometheus `/metrics` (`che_http_requests_total`, latency histogram, `che_ssh_relay_active_tunnels`), optimistic CAS HA conflict-retry across all mutable stores, PostgreSQL 16 HA (`MaxOpenConns: 64`) + `che_leader_leases`, `/v1/bootstrap`, `/v1/events/stream` SSE, templates/presets, quotas, SCIM 2.0, groups, 10 MCP tools (`/mcp`), and SIEM `CSV`/`JSONL` audit export. |
| `cmd/che-nfs-ext4-csi/` | Zero-dependency Kubernetes CSI v1 driver (`nfs-ext4.che.eclipse.org`, pure Go 1.26 stdlib `h2c` gRPC + protobuf) mapping each workspace RWO PVC (`StorageClass/che-nfs-ext4` with `allowVolumeExpansion: true`, `csi-resizer`, `deploy/extensions/nfs-ext4-csi.yaml`) to a dedicated sparse `ext4` disk image (`/srv/che-shared-nfs/disks/<pv>.img`) loop-mounted onto `/projects` on worker nodes (`0.22s` for 2,000 files, preserving `PodSecurity=restricted` and cross-node mobility), with atomic split-brain lock + background heartbeat + `--lock-ttl` crash recovery, automatic `e2fsck -p`, online `ControllerExpandVolume`/`NodeExpandVolume` (`losetup -c` + `resize2fs`), and CSI `CLONE_VOLUME` sparse cloning. |
| `cmd/che-ssh-relay/` | Stateless, horizontally scalable (`3+` replicas + PDB + `topologySpreadConstraints`, `:8092`/`:18092`, `--auto-tls` TLS 1.3) HTTP `101 Upgrade: che-ssh-relay/v1` wildcard SSH gateway dynamically resolving `<ws> -> PodIP:SSHPort` via `X-Che-Internal-Token` with `TCP_NODELAY` & `64 KiB` `sync.Pool` buffers. |
| `cmd/che-agent/` | In-workspace static Ed25519 certificate-only SSH/SFTP server (`:2222`, `force-command` + env allowlist + loopback `direct-tcpip`), 50M-LOC Git/watcher bootstrapper (`O_NOFOLLOW`), async `dotfiles_repo` & template `post_start_script` runner, and loopback activity daemon (`127.0.0.1:3333`/`:13333`). |
| `cmd/che-ssh-ca/` | Verifies RS256 Entra ID OIDC JWTs (`iss` + `aud` mandatory, RSA `>= 2048`, `/v1/scim/revoked` check) and signs 8-hour `ssh-ed25519-cert-v01@openssh.com` user certificates (`permit-agent-forwarding` disabled by default). |
| `cmd/che-ssh-auth/` | Cross-platform developer CLI (`che-ssh-auth` / `che-ssh-auth.exe`) minting OIDC SSH user certs, validating `config-ssh` inputs, self-diagnosing workstation setup (`doctor --json`), and running `stdio --auto-direct` (`300ms` Calico BGP `PodIP:2222` probe with TLS 1.3 HTTP `Upgrade` relay fallback). |
| `cmd/che-policy-webhook/` | Mutating & Validating Admission Webhook (`:8443`) gating `DevWorkspace`, `v1/Pod`, and `pods/ephemeralcontainers` (`--require-catalog-template=true`, BYO AI key blocking across `env`/`envFrom`/`commands`, `pod-overrides` sanitization, lowercase proxy stripping, HMAC stamp). |
| `cmd/che-copilot-egress-proxy/` | 3-replica (`+PDB`) L7 HTTP `CONNECT` proxy (`:3128`) with DNS-pinning IMDS/private-IP dialer, `64 KiB` `sync.Pool` buffers, `enterprise_domain_only: true`, and internal-token-protected `/v1/pods` & `/v1/audit`. |
| `cmd/che-pod-sync/` | Watches running workspace pods (Calico BGP `podIP` / Multus IPv4) and updates `che-ws-dns-hosts` (`resourceNames`-scoped Role) and Copilot proxy attribution. |
| `cmd/che-local-oidc/` | Loopback-only (`127.0.0.1`) offline RS256 OIDC Discovery/JWKS/token issuer for Tier 1 local sandboxes and E2E tests. |

### Libraries (`pkg/`)

| Subsystem | Packages |
| :--- | :--- |
| **HA Store, Network Guard & Scale** | `pkg/store` (`FileStore` `0600` + `PostgresStore` `che_kv_state` JSONB CAS & `che_leader_leases` + `EventHub` 1024-capped SSE), `pkg/autotls` (zero-config ECDSA P-256 TLS 1.3 cert manager), `pkg/netguard` (DNS-pinning SSRF/IMDS/control-plane loopback blocker), `pkg/scalebench` (300-user × 50M-LOC `-race` benchmark). |
| **Workspaces & K8s Dedicated Storage** | `pkg/workspaces` (`<user>-<hash8>-che` Namespace, per-namespace `RoleBinding`, `ResourceQuota`, dedicated RWO `ws-<name>-pvc` with `projects`/`vscode-server`/`cache` subPaths, unique UID `[100000, 599999]`, BOLA checks), `pkg/prebuild` (`MaxClones: 32` golden snapshot leasing), `pkg/templates`. |
| **Quotas, Groups & Identity** | `pkg/quotas` (group + per-user overrides, `SuspendCompute()` retained stopped storage, Postgres auto-migration), `pkg/groups`, `pkg/samlsp` (single-pass `RawToken()` DOM XSW-proof SAML 2.0 SP + Assertion ID replay cache), `pkg/scim` (persisted `Deleted` revocation), `pkg/extauth`. |
| **SSH, Relay & Agent** | `pkg/agent` (OpenSSH cert-only server, `StdinPipe`, 15s pre-auth deadline, `force-command`, `monorepo.go` `O_NOFOLLOW`), `pkg/sshca`, `pkg/sshrelay` (authenticated endpoints, IMDS dial block, TLS 1.3 `DialRelay`). |
| **Policy, AI Firewall & Observability** | `pkg/policy`, `pkg/copilotproxy`, `pkg/lifecycle` (capped `MaxDeadline`), `pkg/podsync`, `pkg/portshare` (owner-bound + `netguard`), `pkg/audit`, `pkg/buildlog`, `pkg/enterprise` (persisted SA `TokenHash`), `pkg/insights`, `pkg/metrics`, `pkg/notify`, `pkg/mcpserver` (role-scoped), `pkg/e2e`. |

---

## Critical Engineering Lessons Learned (DO / DON'T Invariants)

1. **50M-LOC Linux `inotify` Per-UID Exhaustion (`pkg/workspaces/manager.go`, `deploy/microk8s/99-che-50mloc-sysctl.yaml`):**
   - Linux accounts `fs.inotify.max_user_watches` **per real kernel UID per worker node**, not per pod. Co-locating multiple 50M-LOC pods under static `UID 10001` exhausts watchers (`ENOSPC`).
   - **ALWAYS** assign deterministic unique UIDs per workspace (`WorkspaceUID` in `[100000, 599999]`), raise `fs.inotify.max_user_watches=4194304` & `vm.max_map_count=1048576`, seed `feature.manyFiles=true` + `core.fsmonitor=true` via `O_NOFOLLOW` (`pkg/agent/monorepo.go`), and mount persistent `projects`, `vscode-server`, and `cache` PVC `subPath`s (use `--lab-resource-cap=true` only on small single-node lab VMs).
2. **Cross-Namespace CSI `VolumeSnapshot` Cloning & Bounded Fan-Out (`pkg/prebuild/pool.go`, `pkg/workspaces/k8s_storage.go`):**
   - Kubernetes requires `pvc.spec.dataSource` (`VolumeSnapshot`) to exist in the **same namespace** as the PVC. Materialize a pre-bound `VolumeSnapshotContent` (`deletionPolicy: Retain`) + local `VolumeSnapshot` inside `<user>-<hash8>-che`, and bound snapshot fan-out to `MaxClones: 32` across rotated golden lineages.
3. **Collision-Proof `<user>-<hash8>-che` Namespaces, Per-Namespace RBAC & CEL `ValidatingAdmissionPolicy` Quirk (`pkg/workspaces/k8s_storage.go`, `deploy/extensions/namespace-and-rbac.yaml`):**
   - Append the 8-hex-char SHA-256 UPN suffix in `UserNamespaceForUPN` and verify `che.microk8s.io/owner-upn` on `409 Conflict` so `alice.smith` and `alice-smith` never share a namespace.
   - **NEVER** grant cluster-wide `pods` write to `che-lifecycle-controller`; bind `ClusterRole/che-workspace-manager` via per-namespace `RoleBinding` inside `*-che` namespaces, enforced by a CEL `ValidatingAdmissionPolicy`.
   - **Kubernetes API Trap:** `ValidatingAdmissionPolicy` `resourceRules[].operations` supports ONLY `"*"`, `"CREATE"`, `"UPDATE"`, `"DELETE"`, `"CONNECT"` — **NEVER include `"PATCH"`** (Kubernetes maps `PATCH` to `"UPDATE"` and rejects `"PATCH"` as `Unsupported value`).
   - Keep `che-extensions` at `pod-security.kubernetes.io/warn: restricted` when running `che-postgres` with `hostPort: 15432`, while enforcing `pod-security.kubernetes.io/enforce: restricted` + `automountServiceAccountToken: false` on all `<user>-<hash8>-che` workspace pods.
4. **PostgreSQL 16 HA Store, Auto-Migration & `JSONB` Inspection (`pkg/store`, `pkg/quotas`, `pkg/workspaces`):**
   - When `SetPersister` runs before `SetStateFile`, keep PostgreSQL authoritative if `state_key` exists, and auto-migrate local JSON into `che_kv_state` only when PostgreSQL is empty on first upgrade. In `psql`, query `octet_length(payload::text)` rather than `length(payload)` (`payload` is `JSONB`).
5. **Internal Control-Plane Loopback Binding & `X-Che-Internal-Token` (`cmd/che-lifecycle-controller`, `cmd/che-console`, `cmd/che-ssh-relay`):**
   - **NEVER** expose `:8090`/`:18090` (`che-lifecycle-controller`), `:8443`/`:18443` (`che-policy-webhook`), `:13333` (`che-agent` HTTP), `:13128` (`che-copilot-egress-proxy`), or `:13100` (`openvscode-server`) on external/VPN Security Groups. Bind co-located internal daemons to `127.0.0.1` and require `X-Che-Internal-Token` (`CHE_INTERNAL_API_TOKEN` via `0600` `EnvironmentFile`, never CLI `argv`); route external SSH relay clients through stateless `che-ssh-relay` (`:8092`/`:18092`).
6. **Proxy Header Spoofing, `bcrypt` Form Login & Antigravity Webview Quirk (`cmd/che-console/auth.go`):**
   - Keep `--trust-forwarded-headers=false` by default (requiring `--trusted-proxy-cidrs` when enabled) and enforce `isUserRevoked` across proxy headers, cookies, OIDC callback, SAML ACS, and `che-ssh-ca`.
   - `POST /login` parses `application/x-www-form-urlencoded` (`email` & `password`), hashes passwords with `bcrypt` in `0600` `users.json`, enforces `429` rate limiting + `Sec-Fetch-Site`/`Origin` CSRF checks, and **never** exposes `session_token` in JSON, `sessionStorage`, or `?_cs=` URLs. Retain the `250ms` `fetch('/', { credentials: 'same-origin' })` in-place SPA mount fallback for IDE webviews (`Antigravity/2.35.2`) that suppress `303` redirects.
7. **Browser IDE `/stable-*` Routing & Unconditional HTTP+WS Owner Gate (`cmd/che-console/ide_proxy.go`):**
   - Route OpenVSCode root-relative `/stable-*`, `/vscode-remote-resource`, `/webview/*`, and WebSocket `reconnectionToken` paths through `ideProxy` preserving `req.Host`, and enforce `route.found && (role == "admin" || owner == actor)` on **ALL** HTTP and WebSocket requests with **zero** `127.0.0.1:13100` fallback.
8. **SAML 2.0 XML Signature Wrapping (XSW) Prevention (`pkg/samlsp/samlsp.go`):**
   - **NEVER** verify XMLDSig via regex/substring extraction + full-document `xml.Unmarshal`. Always use the single-pass `RawToken()` DOM verifier (`1` `<Assertion>`, `1` `<Signature>`, unique `ID`s, SHA-256+, RSA `>= 2048`) and unmarshal `<Assertion>` strictly from the canonicalized verified signed subtree bytes with mandatory `<Conditions>`, `<AudienceRestriction>`, `Destination`, `Recipient`, and Assertion `ID` replay tracking.
9. **DNS-Pinning SSRF, Cloud IMDS & EC2 `HopLimit=1` (`pkg/netguard`, `pkg/copilotproxy`, `deploy/networking/*`):**
   - Use `pkg/netguard` (and `copilotproxy`'s DNS-pinning dialer) to block `169.254.0.0/16`, `fd00:ec2::/32`, `fe80::/10`, private subnets, and control-plane loopback ports. On AWS EC2, always set `HttpTokens=required` **and `HttpPutResponseHopLimit=1`** alongside the order-10 Calico `GlobalNetworkPolicy` IMDS deny rule.
10. **OpenSSH Server `StdinPipe`, Persistent Host Keys & TLS 1.3 `DialRelay` (`pkg/agent/sshserver.go`, `pkg/sshrelay/relay.go`):**
    - Use `cmd.StdinPipe()` (never `cmd.Stdin = ch`) so `cmd.Wait()` never deadlocks; set a 15s pre-auth handshake deadline, enforce `CriticalOptions["force-command"]`, allowlist SSH `env` vars, and restrict `direct-tcpip` to loopback; use `tls.DialWithDialer` (`MinVersion: tls.VersionTLS13`) for `https://` in `DialRelay`.
11. **Kubernetes `ResourceQuota` `PATCH`, Fast Pod Stop & Retained Stopped Storage (`pkg/workspaces/k8s_storage.go`, `pkg/quotas/quotas.go`):**
    - Update existing `ResourceQuota`s via `PATCH` (`application/merge-patch+json`, never `PUT`), pass `?gracePeriodSeconds=0` on `StopWorkspacePodKeepPVC`, and call `Quotas.SuspendCompute()` on `Stop()` (releasing CPU/RAM while retaining dedicated PVC `StorageGiB` until `Delete()`).
12. **AWS Client VPN `.ovpn` `remote-random-hostname`, Terraform `.tftpl` Escaping & GitHub `workflow` Scope:**
    - Strip leading `*.` (`trimprefix(dns_name, "*.")`) in `.ovpn` configs using `remote-random-hostname` so OpenVPN 2.7 resolves `<hex>.cvpn-endpoint-...` cleanly.
    - Escape all bash `${VAR}` expansions as `$${VAR}` inside Terraform `.tftpl` files, and store GitHub Actions templates in `ci/github-actions-*.yml` when pushing with OAuth tokens lacking `workflow` scope (`.github/dependabot.yml` works without `workflow` scope).
13. **OpenSSH 9+/10+ `scp` SFTP Subsystem & Arbitrary Pod UID `/etc/passwd` Registration (`Dockerfile.workspace`, `pkg/workspaces/k8s_storage.go`):**
    - OpenSSH 9+/10+ `scp` (used by VS Code's `remote.SSH.localServerDownload: "always"`) defaults to the `sftp` subsystem. `che-agent` requires **both** `/usr/lib/openssh/sftp-server` (`openssh-sftp-server`) **and** the pod's unique non-root UID `[100000, 599999]` registered in `/etc/passwd` (`chmod 0666 /etc/passwd` + runtime append on boot) — otherwise `sftp-server` exits with `No user found for uid <N>`.
14. **NFSv4 Small-File & `subPath` Pitfalls → Sparse `ext4` Disk Images (`cmd/che-nfs-ext4-csi`, `deploy/extensions/nfs-ext4-csi.yaml`):**
    - Multiple `subPath` mounts on NFSv4 cause `CreateContainerConfigError`, and unpacking 4,500 tiny `vscode-server` files directly over NFSv4 takes 2–3 minutes. Use a single `/projects` mount (`HOME=/projects/.home`) backed by `StorageClass/che-nfs-ext4` (sparse `ext4` disk image loop-mounted by `che-nfs-ext4-csi` — `2,000` files in `0.22s`).
    - **CSI v1 Wire & RBAC Rules (verified live on 2-node AWS MicroK8s):** `GetPluginCapabilities` must advertise `VolumeExpansion.ONLINE` (`1`) and `OFFLINE` (`2`) alongside `CONTROLLER_SERVICE`; `ControllerExpandVolume` must skip offline `e2fsck` and return `node_expansion_required = true` when `<vol>.img.lock` exists (delegating `losetup -c` + online `resize2fs` to `NodeExpandVolume`); `CreateVolume` must decode `CreateVolumeRequest.volume_content_source` at field `6` (`secrets = 5`) and echo `Volume.content_source` at field `4`; and `ClusterRole/che-nfs-ext4-csi-provisioner` requires `update` and `patch` on `persistentvolumes`.
15. **Lab Pod Memory Limit Floor (`pkg/workspaces/k8s_storage.go`):**
    - Never cap `lab_resource_cap` memory below `2Gi` (`256Mi` causes immediate cgroup OOM-thrashing / unresponsive UI when clicking "Yes, I trust the authors" in VS Code). Keep compact `requests` (`100m` / `128Mi`) with `2000m` / `2Gi` burst `limits`.
16. **OpenVSCode `--server-base-path /ide/<ws>` Trailing-Slash Quirk (`cmd/che-console/ide_proxy.go`):**
    - In-pod OpenVSCode Server returns `200` on `/ide/<ws>` and `404` on `/ide/<ws>/`. Strip the trailing slash on root `/ide/<ws>/` requests in `ide_proxy.go` for `in-pod` workspaces.
17. **K8s `NetworkPolicy` RBAC, Reconciliation & Port-Share Dynamic PodIP (`pkg/workspaces/k8s_storage.go`, `pkg/portshare/portshare.go`):**
    - Both `ClusterRole/che-workspace-manager` and `ClusterRole/che-lifecycle-sa-role` must include `networking.k8s.io/networkpolicies`; `ensureWorkspaceNetworkPolicy` must reconcile via `PUT` on `409 Conflict` and propagate errors (never swallow HTTP `403`).
    - Dynamically resolve live `pod_ip` via `WorkspaceResolver` in `portshare.ServeShare` and `List` so shared ports survive workspace Stop/Start and node rescheduling.
18. **Server-Enforced Canonical Naming & Lowercase `ws.Status` (`pkg/workspaces/manager.go`):**
    - `Create` unconditionally enforces `<username>-<uid>-<customtext>` via `CanonicalWorkspaceName(actor, req.Name)` so users cannot spoof another user's prefix; always compare `ws.Status` with `strings.EqualFold(ws.Status, "running")` (persisted status is lowercase `"running"` / `"stopped"`).
19. **400-Session HA Heartbeat Batching & Proxy Pools (`cmd/che-lifecycle-controller/app.go`, `pkg/lifecycle/controller.go`):**
    - Poll in-pod agents with a bounded 32-worker pool + shared `http.Client` and persist once per sweep via `RecordActivityBatch` (1 DB write instead of 400). Always configure explicit `MaxIdleConns` / `MaxIdleConnsPerHost` on reverse-proxy transports (never rely on Go's default `2`).
20. **AWS Lab IAM Limits & Chrome CDP Testing Conventions:**
    - In the `eu-west-1` lab IAM account (`logs:CreateLogGroup` and `elasticfilesystem:*` unavailable), set `enable_vpn_cloudwatch_logs = false` and `enable_shared_nfs = true` (`100 GiB` encrypted `gp3` EBS exported via private NFSv4).
    - For Chrome CDP tests, launch an isolated headless Chromium on a dedicated port (`--headless=new --remote-debugging-port=9223 --user-data-dir=/tmp/...`), click `#login-btn` on `/login` (never `form.submit()`), and use `/api/lifecycle/v1/*` and `/admin/users`. Remember `onboard-workstation.sh` signs the lab workstation cert with both `admin@corp.internal` and `dev@corp.internal` principals, so test cross-principal SSH rejection against a 3rd user's workspace.

---

## Build, Test & Release Workflow

```bash
# 1. Focused package test during development (always with -race and offline)
GOPROXY=off go test -race ./pkg/netguard/... ./pkg/store/... ./pkg/workspaces/... ./cmd/che-console/...

# 2. Full repository gate (vet + 39/39 -race packages incl. 300-user scalebench + 92 manifest docs + shell lint)
GOPROXY=off make check && GOPROXY=off make coverage-gate

# 3. Validate Terraform / OpenTofu AWS Private VPN Lab offline
(cd terraform/aws-private-vpn-lab && tofu fmt -check && tofu init -backend=false && tofu validate)

# 4. Build all 11 Linux/Windows binaries & always clean before git commit
GOPROXY=off make all
rm -rf dist && make clean
```

When cutting a release (`vX.Y.Z`), keep version strings aligned across:
1. `cmd/che-console/main.go` (`const consoleVersion = "vX.Y.Z"`)
2. `charts/che-microk8s-extensions/Chart.yaml` & `values.yaml` (`version`, `appVersion`, `image.tag`)
3. `terraform/aws-private-vpn-lab/variables.tf` (`che_release_version` default)
4. `CHANGELOG.md`, `README.md`, and `docs/CURRENT_STATE.md`
