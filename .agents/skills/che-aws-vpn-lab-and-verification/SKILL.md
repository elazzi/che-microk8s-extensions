---
name: che-aws-vpn-lab-and-verification
description: >-
  Operates, upgrades in-place, and verifies the private AWS VPC + Client VPN +
  Ubuntu MicroK8s lab Deployment for Eclipse Che Enterprise Extensions, including
  bastion ProxyCommand SSH, MicroK8s ServiceAccount RBAC, 10-pillar corporate
  readiness checks, and Chrome DevTools (:9222) UI verification. Use when deploying
  to AWS, upgrading the live MicroK8s lab, running readiness audits, or tearing down AWS resources.
---

# Che AWS Private VPN + MicroK8s Lab & Live Verification

Use this skill when connecting to, upgrading, auditing, or tearing down the private AWS `eu-west-1` MicroK8s lab.

## 1. Security & Credential Rules

- **Never** write AWS access keys, secret keys, session tokens, or `.signing.key` / `secrets.env` contents to repository files, logs, or Markdown artifacts.
- Workload MicroK8s instances must remain **private-only (`PUBLIC_IP=None`)** inside the private subnet (`10.50.10.0/24`), reachable only via AWS Client VPN (`mutual-TLS`) or an SSH `ProxyCommand` through a bastion whose Security Group is locked strictly to the operator's `/32` IP.
- Always confirm with the user before tearing down an active AWS lab if they previously asked to keep it running.

## 2. Safe Remote SSH Execution Pattern (Avoiding Heredoc Stdin Traps)

Load `state.env` from the conversation scratch directory and proxy through the `/32`-locked bastion:

```bash
source "<scratch-dir>/aws-vpn-deploy/state.env"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -i ${SSH_KEY_FILE}"
PROXY="ssh ${SSH_OPTS} -W %h:%p ubuntu@${BASTION_PUBLIC_IP}"

# CRITICAL: Always pass -n to single-command ssh calls, or use 'bash -s' <<'EOF'
# without nested stdin-consuming ssh commands inside loops!
ssh -n ${SSH_OPTS} -o ProxyCommand="${PROXY}" ubuntu@${PRIVATE_IP} 'systemctl is-active che-agent che-lifecycle che-console'
```

## 3. In-Place `vX.Y.Z` Upgrade on MicroK8s Node

1. Upload `dist/che-microk8s-extensions-vX.Y.Z-linux-amd64.tar.gz` to `ubuntu@${PRIVATE_IP}:/tmp/`.
2. Ensure `ClusterRole` + `ClusterRoleBinding` `che-workspace-storage-provisioner` grants `namespaces`, `resourcequotas`, `persistentvolumeclaims`, and `pods` (`get`, `list`, `watch`, `create`, `update`, `patch`, `delete`) to `ServiceAccount` `che-extensions/che-lifecycle-controller`.
3. Ensure `/opt/che-microk8s/cfg/secrets.env` (`0600`) defines `KUBE_API_URL=https://127.0.0.1:16443`, `KUBE_BEARER_TOKEN` (from `sudo microk8s kubectl create token che-lifecycle-controller -n che-extensions --duration=8760h`), `KUBE_INSECURE_SKIP_TLS_VERIFY=true`, `CHE_WORKSPACE_STORAGE_CLASS=microk8s-hostpath`, `SCIM_BEARER_TOKEN`, and `CHE_SSH_RELAY_TOKEN`.
4. Stop `che-console che-lifecycle che-agent` (to prevent `Text file busy`), extract `/tmp/che-microk8s-extensions-vX.Y.Z-linux-amd64.tar.gz` into `/opt/che-microk8s/bin`, `sudo systemctl daemon-reload`, and start `che-agent che-lifecycle che-console`.

## 4. Live Corporate Readiness & UI Verification Checklist

1. **Health & Version:** `curl -fsS http://127.0.0.1:18088/healthz` -> verify `"version":"vX.Y.Z"`.
2. **Dedicated PVC & Stopped Storage Quota:**
   - `POST /login` (form-urlencoded `email` & `password`) -> `POST /api/lifecycle/v1/ws` -> verify `sudo microk8s kubectl get ns,resourcequota,pvc,pod -n <user>-che` shows `PodSecurity=restricted`, `Bound` RWO PVC, and `1/1 Running` non-root pod (`uid=10001`).
   - `POST /api/lifecycle/v1/ws/<name>/stop` -> verify Pod terminates, PVC remains `Bound`, `GET /api/lifecycle/v1/quotas/usage` drops `cpu` while retaining `storage_gib`, and `Start` re-attaches the PVC with `/projects` data intact.
3. **Zero-Trust Security Gates:**
   - Unauthenticated `GET /v1/ssh-relay/<ws>` -> `HTTP 401`; unauthenticated `GET /scim/v2/Users` -> `HTTP 401`.
   - Cross-user `GET /ide/<ws>/` -> `HTTP 403`; direct VPC `:13100` -> `Connection refused`.
   - Privileged pod in `<user>-che` or `che-workspaces` -> blocked by Kubernetes `PodSecurity "restricted:latest"`.
4. **Browser Visual Audit (Chrome CDP `127.0.0.1:9222`):**
   - Forward local port (`ssh -L 18088:127.0.0.1:18088`) and verify `/login`, Admin views, and Developer views at `1440×900` (`0` console errors, `0px` horizontal overflow, no duplicate workspace rows).
