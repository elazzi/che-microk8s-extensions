# Eclipse Che Enterprise Extensions — Agent Context (`AGENTS.md`)

This file is the canonical project map and engineering contract for **`elazzi/che-microk8s-extensions`**.
Read [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md) first for the one-page current-state contract separating live-verified capabilities from open physical hardware and owner gates.
Source files, `go.mod`, `Makefile`, and `charts/che-microk8s-extensions/Chart.yaml` take precedence over prose.

---

## Golden Rules

1. **Strict Clean-Room `EPL-2.0` License Firewall:** Every source file, script, HTML template, and manifest must remain 100% clean-room `EPL-2.0` (`SPDX-License-Identifier: EPL-2.0`). Never copy, translate, or vendor AGPL code from external AGPL repositories or any copyleft-incompatible repository.
2. **Minimal External Dependency Surface:** Keep `go.mod` limited to `golang.org/x/crypto`, `golang.org/x/sys`, and pure-Go `github.com/lib/pq` (PostgreSQL HA driver) plus the Go standard library (`net/http`, `database/sql`, `crypto/*`, `encoding/*`). Implement Kubernetes REST calls, SAML 2.0 XMLDSig, OIDC PKCE/JWKS, SCIM 2.0, MCP JSON-RPC 2.0, and Prometheus exposition directly on Go stdlib so air-gapped offline builds (`GOPROXY=off`) always succeed with zero CVE churn.
3. **Never Leak Secrets or Credentials:** Never write AWS access keys, Entra client secrets, SCIM bearer tokens, SSH private keys, `.signing.key`, or session cookies into Git, logs, URL query parameters, CLI output, or Markdown docs. Store runtime secrets with `0600` permissions (`oidc.enc`, `saml.enc`, `.signing.key`, `secrets.env`).
4. **Check Matching `.agents/skills/che-*` Before Modifying Subsystems:**
   - Architecture & adding endpoints/UI: [.agents/skills/che-enterprise-architecture/SKILL.md](.agents/skills/che-enterprise-architecture/SKILL.md)
   - OIDC, SAML 2.0, SCIM 2.0, Groups, Policy Webhook & Copilot RBAC: [.agents/skills/che-identity-and-rbac/SKILL.md](.agents/skills/che-identity-and-rbac/SKILL.md)
   - Per-user K8s PVCs, storage quotas, SSH CA/Relay & `/ide/<ws>/` proxy: [.agents/skills/che-storage-ssh-and-ide/SKILL.md](.agents/skills/che-storage-ssh-and-ide/SKILL.md)
   - AWS Private VPN + MicroK8s lab & Chrome CDP verification: [.agents/skills/che-aws-vpn-lab-and-verification/SKILL.md](.agents/skills/che-aws-vpn-lab-and-verification/SKILL.md)
5. **Race-Test & Validate Offline Before Every Commit/Release:** Run `GOPROXY=off make check` (`go vet ./...`, `go test -race ./...`, `python3 scripts/validate-manifests.py`) and clean `bin/` / `dist/` (`make clean`) before committing.

---

## Project Overview & Baseline

| Item | Value (`2026-12-12`) |
| :--- | :--- |
| **Remote** | `https://github.com/elazzi/che-microk8s-extensions.git` (`main`) |
| **Release Baseline** | `v2.0.1` (Chart `2.0.1`, `consoleVersion = "v2.0.1"`, 300-User × 50M-LOC Scale + Full Security & CVE Hardening) |
| **Go Binaries (`cmd/`)** | 10 (`che-agent`, `che-console`, `che-copilot-egress-proxy`, `che-lifecycle-controller`, `che-local-oidc`, `che-pod-sync`, `che-policy-webhook`, `che-ssh-auth` + `.exe`, `che-ssh-ca`, `che-ssh-relay`) |
| **Go Packages (`pkg/`)** | 28 (`29/29` packages tested under `go test -race` including `cmd/che-console`, `pkg/netguard`, `pkg/store`, `pkg/scalebench`; `0` OSV CVEs) |
| **Companion Repos (`elazzi/*`)** | `che-dashboard`, `che-operator`, `devworkspace-operator`, `che` |

---

## Source Map

### Binaries (`cmd/`)

| Binary | Responsibility |
| :--- | :--- |
| `cmd/che-console/` | Enterprise Portal (`:18088`), local/SCIM user auth (`auth.go`), Entra ID OIDC + PKCE `S256` (`oidc.go`), zero-dep SAML 2.0 SP (`saml.go`), owner-checked `/ide/<workspace>/` Browser VS Code HTTP+WS reverse proxy (`ide_proxy.go`), embedded SPA (`ui/index.html`), optional TLS 1.3 (`--tls-cert`/`--tls-key`). |
| `cmd/che-lifecycle-controller/` | Control-plane API (`:18090`): workspace CRUD & K8s PVC provisioner wiring, idle autostop & cron autostart, template/preset catalog, per-group & per-user quotas, wildcard SSH relay (`/v1/ssh-relay/<ws>`), SCIM 2.0 (`/scim/v2/*` + `/v1/scim/revoked`), Enterprise Groups (`/v1/groups`), Service Accounts, Port Shares, Prebuilds, Build Logs, Insights, 10 MCP tools (`/v1/mcp`), and JSONL audit sink. |
| `cmd/che-agent/` | In-workspace static Ed25519 certificate-only SSH/SFTP server (`:2222`), `direct-tcpip` port forwarding for VS Code Remote-SSH, and unified SSH + Browser (`/activity/tick`) heartbeat reporter. |
| `cmd/che-ssh-ca/` | Verifies RS256 Entra ID OIDC JWTs against JWKS and signs 8-hour `ssh-ed25519-cert-v01@openssh.com` user certificates scoped to the caller's UPN and Entra group OIDs. |
| `cmd/che-ssh-auth/` | Cross-platform developer CLI (`che-ssh-auth` / `che-ssh-auth.exe`) minting OIDC SSH user certs and running `stdio` HTTP `Upgrade: che-ssh-relay/v1` ProxyCommand tunnels (`CHE_SSH_RELAY_TOKEN`). |
| `cmd/che-policy-webhook/` | Kubernetes Mutating & Validating Admission Webhook (`:8443`) enforcing `--require-catalog-template=true` default-deny, Entra group template ACLs, BYO AI credential blocking, and immutable `ai.che.eclipse.org/copilot-access` labels + HMAC policy stamp. |
| `cmd/che-copilot-egress-proxy/` | L7 HTTP `CONNECT` proxy (`:3128`) permitting only GitHub Copilot Enterprise & licensed `*.ghe.com` domains (`enterprise_domain_only: true`), attributing requests via `podIP -> {workspace, actor}`. |
| `cmd/che-pod-sync/` | Watches running `DevWorkspace` pods (Calico BGP `podIP` / Multus IPv4), updates `ssh.che.eclipse.org/*` annotations, CoreDNS (`che-ws-dns-hosts`), and `che-copilot-egress-proxy` attribution. |
| `cmd/che-local-oidc/` | Offline RS256 OIDC Discovery/JWKS/token issuer used by `scripts/deploy-local.sh` and E2E tests. |

### Libraries (`pkg/`)

| Subsystem | Packages |
| :--- | :--- |
| **Workspaces & K8s Dedicated Storage** | `pkg/workspaces` (`manager.go`, `k8s_storage.go`: `<user>-che` Namespace, `ResourceQuota/user-storage-quota`, dedicated `ws-<name>-pvc` RWO PVC, non-root `Pod/ws-<name>`), `pkg/prebuild` (PowerStore `VolumeSnapshot` warm pool), `pkg/templates` (versioned templates, presets, parameters). |
| **Quotas, Groups & Identity** | `pkg/quotas` (group quotas, per-user overrides, `SuspendCompute()` retained stopped storage), `pkg/groups` (teams, `Member`/`Leader` roles, SAML/OIDC group sync), `pkg/samlsp` (zero-dep SAML 2.0 SP XMLDSig + replay guard), `pkg/scim` (SCIM 2.0 + revocation list), `pkg/extauth`. |
| **SSH, Relay & Agent** | `pkg/agent` (OpenSSH cert-only server, `StdinPipe` exec, SFTP, `direct-tcpip`), `pkg/sshca` (OIDC JWKS + Ed25519 cert signer), `pkg/sshrelay` (HTTP `Upgrade: che-ssh-relay/v1` multiplexer, `TCP_NODELAY`, `64 KiB` `sync.Pool`, token validator, throughput telemetry). |
| **Policy, AI Firewall & Lifecycle** | `pkg/policy` (admission mutation/validation, BYO AI key blocker), `pkg/copilotproxy` (Copilot Enterprise L7 allowlist), `pkg/lifecycle` (idle autostop, cron schedules, K8s patcher), `pkg/podsync`, `pkg/portshare`. |
| **Observability, Enterprise & MCP** | `pkg/audit` (append-only JSONL SIEM logger), `pkg/buildlog` (`buildlogs.json`), `pkg/enterprise` (license, appearance, service accounts, SSH session logs), `pkg/insights`, `pkg/metrics`, `pkg/notify`, `pkg/mcpserver` (10 JSON-RPC 2.0 MCP tools), `pkg/e2e`. |

---

## Critical Engineering Lessons Learned (DO / DON'T Invariants)

1. **OpenSSH Server `os/exec` Stdin Deadlock (`pkg/agent/sshserver.go`):**
   - **NEVER** assign an `ssh.Channel` directly to `cmd.Stdin = ch`. Go's `os/exec.Cmd.Wait()` blocks on its internal stdin `io.Copy` goroutine until EOF, while OpenSSH clients wait for `exit-status` before closing stdin—causing a permanent hang.
   - **ALWAYS** use `stdinPipe, _ := cmd.StdinPipe()` with a detached `go func() { _, _ = io.Copy(stdinPipe, ch); _ = stdinPipe.Close() }()` so `cmd.Wait()` returns immediately when the child process exits.
2. **Workspace `che-agent` Respawn & Persistent Host Keys (`pkg/workspaces/manager.go`):**
   - **ALWAYS** pass `--host-key-file <workspace-dir>/ssh_host_ed25519_key` to spawned `che-agent` processes and call `ensureAgentLocked()` both during `SetStateFile()` (controller startup) and `Start()`. Ephemeral host keys break VS Code Remote-SSH with `REMOTE HOST IDENTIFICATION HAS CHANGED`, and missing startup respawn causes `502 Bad Gateway` on `/v1/ssh-relay/<ws>`.
3. **AES-256-GCM Signing Key Persistence (`cmd/che-console/auth.go`):**
   - `oidc.enc` and `saml.enc` are encrypted with `a.SigningSecret`. `ensureSecret()` **must** persist `.signing.key` (`0600`) in the state directory; generating an in-memory random secret on restart causes `cipher: message authentication failed` when loading `oidc.enc` / `saml.enc`.
4. **Browser IDE Owner Isolation (`cmd/che-console/ide_proxy.go`):**
   - **NEVER** bind `openvscode-server` or `che-code` to `0.0.0.0`. Bind strictly to `127.0.0.1:13100` and proxy through `che-console` `/ide/<workspace>/`, which enforces session authentication and verifies workspace `OwnerUPN` (or `admin` role) before HTTP/WebSocket upgrade.
5. **Kubernetes REST `ResourceQuota` Updates & Fast Pod Stop (`pkg/workspaces/k8s_storage.go`):**
   - On `POST .../resourcequotas` returning `409 Conflict`, **ALWAYS** update via `PATCH` (`application/merge-patch+json`), **NOT** `PUT` (which fails with `422 Unprocessable Entity` without `metadata.resourceVersion`).
   - On `StopWorkspacePodKeepPVC`, pass `?gracePeriodSeconds=0` on Pod `DELETE` so non-SIGTERM-trapping container commands terminate in ~1s and immediate `Stop -> Start` re-binds the dedicated RWO PVC without a 30s grace delay.
   - Keep `HTTPK8sStorageProvisioner` active whenever `--kube-api-url` is provided, even if `--dry-run` is set for `DevWorkspace` CRD patching (allowing real MicroK8s Namespace/`ResourceQuota`/PVC/Pod provisioning without requiring DWO CRDs).
6. **Stopped Workspace Storage Quota Retention (`pkg/quotas/quotas.go`):**
   - Stopping a workspace **must** call `Quotas.SuspendCompute(owner, ws)` (setting `Stopped: true` so CPU, RAM, and running workspace count drop to `0` while dedicated PVC `StorageGiB` and `TotalVolumes` remain counted). Only `Delete()` calls `Quotas.Release()` after deleting the PVC.
   - Quota precedence in `EffectiveQuotaForUser(upn, groups)` is strictly: **per-user override (`user:<upn>`)** > **highest matching group quota** > **`_default`**.
7. **Console API Proxy Role Gating (`cmd/che-console/auth.go` & `main.go`):**
   - Admin-only mutations (`/v1/quotas`, `/v1/quotas/users`, `/v1/enterprise/*`, `/v1/scim/*`, `/admin/*`) require `u.Role == "admin"`, **except** read-only developer self-inspection endpoints (`GET /api/lifecycle/v1/quotas/usage`, `GET /api/lifecycle/v1/enterprise/appearance`, and developer-scoped `/v1/ws` actions where `X-Forwarded-User` + `X-Forwarded-Groups` are injected server-side from the verified session cookie—never trusted from client headers).
8. **Console SPA Layout & State Hygiene (`cmd/che-console/ui/index.html`):**
   - Maintain the fixed `240px` left sidebar + `56px` single-line top bar, `white-space: nowrap` on table action buttons, `mergeWorkspaces()` deduplication between `/v1/workspaces` (heartbeat tracker) and `/v1/ws` (provisioned manager), and dynamic `consoleVersion` from `/auth/me`.
9. **Remote SSH Automation Heredoc Trap:**
   - When running `ssh ... 'bash -s' <<'EOF'`, any nested `ssh` command inside a loop or subshell **must** pass `ssh -n` so it does not consume remaining stdin lines from the outer heredoc.

---

## Build, Test & Release Workflow

```bash
# 1. Focused package test during development (always with -race and offline)
GOPROXY=off go test -race ./pkg/workspaces/... ./pkg/quotas/... ./cmd/che-console/...

# 2. Full repository gate (vet + 26/26 -race packages + 24 manifest files)
GOPROXY=off make check

# 3. Build all Linux binaries + Windows che-ssh-auth.exe
GOPROXY=off make all

# 4. Always clean build artifacts before git status / git commit
rm -rf dist && make clean
```

When cutting a release (`vX.Y.Z`), keep version strings aligned across:
1. `cmd/che-console/auth.go` (`const consoleVersion = "vX.Y.Z"`)
2. `charts/che-microk8s-extensions/Chart.yaml` (`version` & `appVersion`)
3. `CHANGELOG.md` and `docs/CURRENT_STATE.md`
