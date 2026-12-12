---
name: che-storage-ssh-and-ide
description: >-
  Manages per-user Kubernetes Namespaces (<user>-che), ResourceQuotas, dedicated
  per-workspace ReadWriteOnce PVCs (Dell PowerStore CSI or microk8s-hostpath),
  retained stopped-workspace storage quotas, per-user quota overrides, OpenSSH CA,
  che-agent, wildcard SSH relay, and owner-gated Browser VS Code (/ide/<ws>/).
  Use when working on workspace storage, quotas, SSH connectivity, or VS Code access.
---

# Che Dedicated Workspace Storage, Quotas, SSH Relay & Dual VS Code

Use this skill when modifying or troubleshooting workspace provisioning, Kubernetes PVCs/quotas, SSH certificate/relay connectivity, or Browser/Desktop VS Code integration.

## 1. Per-User Namespace, `ResourceQuota` & Dedicated RWO PVC (`pkg/workspaces/k8s_storage.go`)

When `che-lifecycle-controller` starts with `--kube-api-url` (e.g. `https://127.0.0.1:16443` on MicroK8s with ServiceAccount `che-extensions/che-lifecycle-controller` bound to `ClusterRole/che-workspace-storage-provisioner`):

1. **Namespace (`UserNamespaceForUPN`):** Maps `ubuntu@corp.internal` -> `ubuntu-corp-internal-che` with `pod-security.kubernetes.io/enforce=restricted`.
2. **`ResourceQuota` (`user-storage-quota`):** Enforces `requests.storage`, `persistentvolumeclaims`, `limits.cpu`, and `limits.memory` from `Quotas.EffectiveQuotaForUser(upn, groups)`.
   - **Rule:** When `POST .../resourcequotas` returns `409 Conflict`, always update via `PATCH` (`application/merge-patch+json`), never `PUT` without `resourceVersion`.
3. **Dedicated PVC (`ws-<name>-pvc`) & Non-Root Pod (`ws-<name>`):**
   - `ReadWriteOnce` PVC using `--workspace-storage-class` (`powerstore-ext4` on Dell PowerStore SAN, `microk8s-hostpath` on single-node MicroK8s).
   - Pod runs as `UID/GID/fsGroup 10001`, `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, `drop: ["ALL"]`, mounting `/projects`.
   - Note: `microk8s-hostpath` uses `WaitForFirstConsumer`, so `ws-<name>-pvc` transitions to `Bound` as soon as `Pod/ws-<name>` schedules.
4. **Stop vs. Delete Lifecycle:**
   - `Stop()`: Calls `StopWorkspacePodKeepPVC` (`DELETE .../pods/ws-<name>?gracePeriodSeconds=0`) and `Quotas.SuspendCompute(owner, name)` — freeing CPU/RAM while **retaining the `Bound` PVC and keeping `StorageGiB` counted**.
   - `Start()`: Re-checks quota and re-creates `Pod/ws-<name>` mounting the existing `ws-<name>-pvc`.
   - `Delete()`: Calls `DeleteWorkspacePodAndPVC` and `Quotas.Release(owner, name)`.

## 2. Per-User vs. Group Quotas (`pkg/quotas/quotas.go`)

- Precedence: `SetUserQuota` (`POST /v1/quotas/users` -> `user:<upn>`) > highest matching Entra/SAML `GroupQuota` (`POST /v1/quotas`) > `_default`.
- Developers inspect live personal usage (including stopped volumes) via `GET /api/lifecycle/v1/quotas/usage`.

## 3. OpenSSH CA, `che-agent` & High-Throughput Wildcard SSH Relay

- **`pkg/agent/sshserver.go`:** Never assign `cmd.Stdin = ch`; always use `cmd.StdinPipe()` with a detached `io.Copy` goroutine so `cmd.Wait()` never deadlocks on OpenSSH `exec`.
- **`pkg/workspaces/manager.go`:** Always pass `--host-key-file <ws-dir>/ssh_host_ed25519_key` to `che-agent` and run `ensureAgentLocked()` on controller startup and `Start()`.
- **`pkg/sshrelay` & `cmd/che-ssh-auth`:**
  - Multiplexes `che.<workspace>` over HTTP `Upgrade: che-ssh-relay/v1` (`/v1/ssh-relay/<ws>`).
  - Keep `TCP_NODELAY`, 15s TCP keepalive, and `64 KiB` `sync.Pool` copy buffers enabled (`~76 MiB/s` verified).
  - Enforce `--relay-token` (`CHE_SSH_RELAY_TOKEN` or active `che_sa_*` Service Account bearer token) at the relay HTTP Upgrade edge.

## 4. Dual VS Code & Owner-Gated Browser IDE Proxy (`cmd/che-console/ide_proxy.go`)

- **Primary IDE:** Native Windows/Linux VS Code via `vscode://vscode-remote/ssh-remote+che.<workspace>/<workdir>` (supports full official GitHub Copilot Enterprise).
- **Secondary Browser IDE:** Keep `openvscode-server` / `che-code` bound strictly to `127.0.0.1:13100` (`--vscode-upstream http://127.0.0.1:13100 --vscode-web-url /ide/`). `che-console` validates the user's session cookie and workspace `OwnerUPN` on `/ide/<workspace>/` before proxying HTTP or WebSocket upgrades (`HTTP 403` on cross-user access).

## Verification Commands

```bash
GOPROXY=off go test -race ./pkg/workspaces/... ./pkg/quotas/... ./pkg/agent/... ./pkg/sshrelay/... ./pkg/sshca/... ./cmd/che-console/...
```
