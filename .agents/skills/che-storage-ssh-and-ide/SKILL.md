---
name: che-storage-ssh-and-ide
description: >-
  Manages collision-proof per-user Kubernetes Namespaces (<user>-<hash8>-che), per-namespace
  RoleBindings + CEL ValidatingAdmissionPolicy, dedicated RWO PVCs, unique 50M-LOC kernel UIDs
  ([100000, 599999]), MaxClones:32 PowerStore VolumeSnapshot thin-clones, retained stopped
  storage quotas, stateless che-ssh-relay + --auto-direct SSH, and HTTP+WS owner-gated Browser
  VS Code (/ide/<ws>/). Use when working on storage, quotas, 50M-LOC scale, SSH, or VS Code.
---
<!-- SPDX-License-Identifier: EPL-2.0 -->

# Che Dedicated Storage, 50M-LOC Scale, Quotas, SSH Relay & Dual VS Code (`v2.0.1`)

Use this skill when modifying or troubleshooting workspace provisioning, Kubernetes PVCs/RBAC/quotas, 50M-LOC monorepo scaling, SSH CA/relay connectivity, or Browser/Desktop VS Code routing.

## 1. Per-User Namespace, Least-Privilege RBAC, Unique UIDs & Dedicated RWO PVCs (`pkg/workspaces`)

1. **Collision-Proof Namespace (`UserNamespaceForUPN`):** Maps `alice@corp.internal` -> `alice-corp-internal-<sha256_8>-che` (`pod-security.kubernetes.io/enforce=restricted`, `che.microk8s.io/owner-upn` verified on `409 Conflict`, DNS-1123 + `url.PathEscape` validated; reserved namespaces `kube-*`, `default`, `che-extensions`, `che-templates`, `eclipse-che` refused).
2. **Least-Privilege Per-Namespace RBAC + CEL Guard:**
   - `che-lifecycle-controller` holds **zero** cluster-wide `pods`/`persistentvolumeclaims`/`resourcequotas` write rules. Instead, it creates a per-namespace `RoleBinding` to `ClusterRole/che-workspace-manager` strictly inside `<user>-<hash8>-che`.
   - Enforced by `ValidatingAdmissionPolicy/che-deny-lifecycle-reserved-namespaces` (**Rule:** `operations` must be `["CREATE", "UPDATE", "DELETE"]` — never include `"PATCH"`, which Kubernetes rejects as `Unsupported value` because `PATCH` maps to `"UPDATE"`).
3. **Unique Kernel UIDs & 50M-LOC Pod/Sysctl Tuning:**
   - Linux `fs.inotify.max_user_watches` is accounted per real kernel UID per worker node. Every workspace receives a deterministic unique UID (`WorkspaceUID(owner, name)` in `[100000, 599999]`), paired with `deploy/microk8s/99-che-50mloc-sysctl.yaml` (`4,194,304` watches, `vm.max_map_count=1048576`), `automountServiceAccountToken: false`, `busybox:1.37.0`, and persistent PVC `subPath` mounts (`projects`, `vscode-server`, `cache`).
   - `pkg/agent.BootstrapMonorepoWorkspace` seeds `feature.manyFiles=true`, `core.fsmonitor=true`, and `.vscode/settings.json` watcher exclusions using `os.Lstat` + `O_NOFOLLOW | O_EXCL`.
   - Pass `--lab-resource-cap=true` (`CHE_LAB_RESOURCE_CAP=true`) only on small single-node lab VMs; disable on multi-node 32–64 GiB 50M-LOC clusters.
4. **Bounded Multi-Clone PowerStore `VolumeSnapshot` Prebuilds (`pkg/prebuild`):**
   - `GoldenSnapshot` enforces `MaxClones: 32` per snapshot across rotated golden lineages. Because Kubernetes requires `pvc.spec.dataSource` in the same namespace as the PVC, `k8s_storage.go` materializes a pre-bound `VolumeSnapshotContent` (`deletionPolicy: Retain`) + local `VolumeSnapshot` inside `<user>-<hash8>-che` before creating `ws-<name>-pvc`.
5. **Stop vs. Delete & Object-Level Authorization:**
   - All `Manager.HTTPHandler()` routes (`GET`, `List`, `Stop`, `Start`, `Delete`, `batch`) enforce caller ownership (`owner == X-Forwarded-Email || X-Che-Role == "admin"`).
   - `Stop()` deletes the Pod (`?gracePeriodSeconds=0`) and calls `Quotas.SuspendCompute()` (retaining the `Bound` PVC and counting `StorageGiB`); `Delete()` deletes Pod + PVC and calls `Quotas.Release()`.

## 2. Direct BGP SSH Fast-Path, Stateless `che-ssh-relay` & `che-agent`

- **`che-ssh-auth stdio --auto-direct`:** Probes direct Calico BGP `<PodIP>:2222` (300ms timeout) and falls back seamlessly to TLS 1.3 HTTP `101 Upgrade: che-ssh-relay/v1` (`pkg/sshrelay.DialRelay`). Validates all `config-ssh` parameters against CRLF/metacharacter injection and verifies host keys via `known_hosts` / `@cert-authority`.
- **Stateless `cmd/che-ssh-relay` (`:8092` / `:18092`, 3+ replicas):** Resolves `<ws> -> PodIP:SSHPort` from `che-lifecycle-controller` using `X-Che-Internal-Token`, fails closed when `CHE_SSH_RELAY_TOKEN` is unset, protects all `/v1/ssh-*` routes, and blocks TCP dials to `169.254.0.0/16` / link-local / multicast.
- **`pkg/agent/sshserver.go`:** Always use `cmd.StdinPipe()` (never `cmd.Stdin = ch`), enforce 15s pre-auth handshake deadline, `checker.Authenticate` + `CriticalOptions["force-command"]`, SSH `env` allowlist (`TERM`, `COLORTERM`, `LANG`, `LC_*`), and loopback-only `direct-tcpip`.

## 3. Dual VS Code & Unconditional HTTP+WS Browser IDE Proxy (`cmd/che-console/ide_proxy.go`)

- **Primary IDE:** Native Windows/Linux VS Code (`Remote - SSH` via `vscode://vscode-remote/ssh-remote+che.<ws>/...`).
- **Secondary Browser IDE:** Routes `/ide/<ws>/*` plus OpenVSCode root-relative `/stable-*`, `/vscode-remote-resource`, `/webview/*`, and WebSocket `reconnectionToken` upgrades through `O(1)` 5s-cached `GET /v1/ws/<ws>` lookup (`<PodIP>:3100` in `in-pod` mode or `127.0.0.1:13100`), enforcing `route.found && (role == "admin" || owner == actor)` unconditionally on **BOTH HTTP and WebSocket** requests with **zero** loopback fallback.

## Verification Commands

```bash
GOPROXY=off go test -race ./pkg/workspaces/... ./pkg/prebuild/... ./pkg/quotas/... ./pkg/agent/... ./pkg/sshrelay/... ./pkg/scalebench/... ./cmd/che-console/...
```
