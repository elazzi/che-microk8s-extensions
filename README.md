<!-- SPDX-License-Identifier: EPL-2.0 -->

# Eclipse Che Extensions for Ubuntu MicroK8s

Clean-room, **Eclipse Public License 2.0 (EPL-2.0)** extensions and production deployment manifests tailoring **Eclipse Che** for an on-premises **Ubuntu MicroK8s** enterprise platform with:

- **Direct Routable IPv4 Workspace Pods** (Calico BGP non-NAT IPPool, or optional Multus Macvlan + Whereabouts IPAM)
- **Zero-Trust Workspace NetworkPolicies** (replacing Che's vanilla Kubernetes `allow-all` defaults)
- **Dell PowerStore CSI Storage** (`per-workspace` RWO NVMe-TCP / iSCSI block PVCs + persistent `/home/user` + `VolumeSnapshot` thin clones)
- **Azure Entra ID OIDC** (`kube-apiserver` group claims + Redis-backed `oauth2-proxy` session store to prevent 4 KB cookie overflow)
- **Dual VS Code Experience** — **Browser (`che-code`)** AND **Native Windows VS Code (`Remote - SSH`)** sharing the same running MicroK8s workspace pod & PowerStore PVC with short-lived Entra ID OpenSSH certificates (zero `kubeconfig`, zero `PermitEmptyPasswords`)
- **Entra ID Group-Scoped Template RBAC** (hard admission webhook + Dashboard catalog filtering)
- **GitHub Copilot Enterprise-Only AI RBAC** (4-layer unbypassable enforcement: Entra ID SCIM/EMU -> Admission Webhook immutable pod label & BYO LLM key blocking -> Zero-Trust NetworkPolicy -> L7 `CONNECT` egress proxy + Windows Intune/GPO VS Code policy)
- **Server-Side Activity Autostop & Compliance Audit Log** (tracking BOTH Native SSH and Browser `che-code` activity)

---

## Ecosystem Repositories (`elazzi/*`)

| Repository | Role | Branch / Notes |
| :--- | :--- | :--- |
| **[elazzi/che-microk8s-extensions](https://github.com/elazzi/che-microk8s-extensions)** | 6 EPL-2.0 Go binaries (`che-agent`, `che-ssh-ca`, `che-ssh-auth`, `che-policy-webhook`, `che-copilot-egress-proxy`, `che-lifecycle-controller`), MicroK8s/Calico/PowerStore/Che manifests, Windows scripts | `main` (this repository) |
| **[elazzi/che-dashboard](https://github.com/elazzi/che-dashboard)** | Entra ID group-filtered template catalog API, `CHE_AI_COPILOT_ENTERPRISE_ONLY` guard on AI config endpoints, one-click **"Open in Windows VS Code (Remote-SSH)"** workspace action | `feat/entra-group-templates-and-windows-vscode` |
| **[elazzi/che-operator](https://github.com/elazzi/che-operator)** | Production `CheCluster` sample profile for Ubuntu MicroK8s + Dell PowerStore CSI + Azure Entra ID | `feat/microk8s-enterprise-profile` |
| **[elazzi/devworkspace-operator](https://github.com/elazzi/devworkspace-operator)** | Core DevWorkspace reconciler (**zero code forks required** — integrates cleanly via `initContainers` and `controller.devfile.io/*` seams) | Upstream-compatible |
| **[elazzi/che-code](https://github.com/elazzi/che-code)** | Browser VS Code (Code-OSS) editor serving `:3100` behind `che-gateway` and reporting activity ticks to `che-agent` (`127.0.0.1:3333/activity/tick`) | Upstream-compatible |

---

## Architecture Overview

```mermaid
flowchart TD
    WinUser["Windows Developer (Native VS Code Remote-SSH + Browser)"]
    Entra["Azure Entra ID (OIDC + Group OIDs + SCIM/EMU)"]
    GHE["GitHub Copilot Enterprise (api.githubcopilot.com / *.ghe.com)"]

    subgraph MicroK8s["Ubuntu MicroK8s Cluster (Calico BGP Non-NAT Routable IPv4)"]
        APISrv["MicroK8s kube-apiserver (Entra ID OIDC + groups claim)"]
        CheGW["che-gateway (oauth2-proxy + Redis -> Traefik -> kube-rbac-proxy)"]
        CheDash["elazzi/che-dashboard (Entra Group Templates + Open in Windows VS Code)"]
        DWO["devworkspace-operator (Upstream)"]

        subgraph CheExt["che-extensions Namespace"]
            PolicyWH["che-policy-webhook (:8443)\nEntra Group RBAC + Immutable Copilot Label"]
            SSHCA["che-ssh-ca (:8080)\nEntra ID JWT -> 8h OpenSSH User Cert"]
            LifeCtrl["che-lifecycle-controller (:8090)\nUnified SSH + Browser Autostop & Audit"]
            CopilotProxy["che-copilot-egress-proxy (:3128)\nCopilot Enterprise-Only L7 CONNECT Proxy"]
        end

        subgraph UserNS["User Namespace (<username>-che) + Zero-Trust NetworkPolicy"]
            WSPod["Workspace Pod (Routable IPv4, e.g. 10.220.42.17)\nche-code (:3100) + vscode-server + che-agent SSH (:2222)"]
            PVC["Dell PowerStore CSI PVC (powerstore-ext4, 30Gi RWO)"]
        end
    end

    WinUser -->|"1. HTTPS Browser"| CheGW
    WinUser -->|"2. OIDC -> 8h SSH Cert"| SSHCA
    WinUser -->|"3. Direct L3 IPv4 TCP/2222"| WSPod
    CheGW <-->|"OIDC id_token"| Entra
    SSHCA <-->|"Verify RS256 JWKS"| Entra
    APISrv <-->|"Validate id_token"| Entra
    CheDash -->|"Caller Bearer Token"| APISrv
    APISrv -->|"Mutate/Validate DevWorkspace"| PolicyWH
    DWO -->|"Reconcile Pod + PVC"| WSPod
    WSPod --- PVC
    WSPod -->|"Unified Activity Heartbeats"| LifeCtrl
    LifeCtrl -->|"Idle Autostop PATCH"| APISrv
    WSPod -->|"Only if copilot-access=true"| CopilotProxy
    CopilotProxy -->|"Enterprise Allowlist Only"| GHE
```

---

## Repository Layout

```text
.
├── cmd/
│   ├── che-agent/                 # In-workspace static SSH/SFTP server + unified activity tracker
│   ├── che-copilot-egress-proxy/  # GitHub Copilot Enterprise-only L7 CONNECT proxy
│   ├── che-lifecycle-controller/  # Server-side idle autostop, cron autostart & JSONL audit sink
│   ├── che-policy-webhook/        # Validating & Mutating Admission Webhook for DevWorkspaces
│   ├── che-ssh-auth/              # Cross-platform Windows/Linux developer CLI (che-ssh-auth.exe)
│   └── che-ssh-ca/                # Entra ID OIDC -> short-lived OpenSSH User CA
├── pkg/                           # Clean-room EPL-2.0 Go packages + unit/race tests
├── deploy/
│   ├── microk8s/                  # kube-apiserver Azure Entra ID OIDC flags
│   ├── networking/                # Calico BGP IPPool, Multus VLAN NAD, Zero-Trust NetworkPolicies
│   ├── storage/                   # Dell PowerStore CSI MicroK8s Helm values, StorageClass, VolumeSnapshotClass
│   ├── che/                       # Redis oauth2-proxy session store & complete CheCluster CR
│   ├── extensions/                # Kustomize bundle (RBAC, webhook, SSH CA, Copilot proxy, lifecycle, templates)
│   └── windows/                   # VS Code Intune/GPO policy JSON & PowerShell Remote-SSH onboarding script
├── scripts/
│   └── validate-manifests.py      # YAML/JSON syntax & required K8s field validator
├── Dockerfile                     # Multi-stage Go builder + minimal distroless/Alpine runtime targets
├── Makefile                       # build, build-windows, test, vet, validate-yaml, clean
└── LICENSE                        # Official Eclipse Public License 2.0
```

---

## Building & Validating Locally

```bash
# Run Go static checks and race-enabled unit tests
make vet
make test

# Build all 6 Linux static binaries into bin/
make build

# Cross-compile Windows developer CLI (bin/che-ssh-auth.exe)
make build-windows

# Validate all YAML & JSON manifests under deploy/
make validate-yaml
```

Build individual container images using the multi-stage `Dockerfile`:

```bash
for svc in che-agent che-ssh-ca che-policy-webhook che-copilot-egress-proxy che-lifecycle-controller; do
  docker build --target "${svc}" -t "ghcr.io/elazzi/${svc}:latest" .
done
```

---

## End-to-End Deployment Guide (Ubuntu MicroK8s)

### Step 1: Configure Azure Entra ID OIDC on MicroK8s

1. Create an Azure Entra ID App Registration:
   - **Web Redirect URI:** `https://che.<CHE_DOMAIN>/oauth/callback`
   - **Public Client Redirect URI:** `http://localhost` (and enable Public Client / Device Code flow for `che-ssh-auth.exe`)
   - **Token Configuration -> Add groups claim:** Select **Groups assigned to the application** (emit **Group ID / OID** in the ID token). Do **not** emit "All groups" to avoid Microsoft's >200 group overage omission.
2. Append the flags from [`deploy/microk8s/kube-apiserver-oidc.conf.example`](deploy/microk8s/kube-apiserver-oidc.conf.example) to `/var/snap/microk8s/current/args/kube-apiserver` on every MicroK8s control-plane node and restart MicroK8s:

   ```bash
   sudo snap restart microk8s.daemon-kubelite
   ```

### Step 2: Configure Routable IPv4 Pod Networking

**Option A — Calico BGP (Recommended):**
Edit the IP pool CIDR and Top-of-Rack BGP peer IPs/ASNs in [`deploy/networking/calico-routable-ippool.yaml`](deploy/networking/calico-routable-ippool.yaml) and apply:

```bash
calicoctl apply -f deploy/networking/calico-routable-ippool.yaml
```

**Option B — Multus Macvlan + Whereabouts IPAM (if BGP peering is unavailable):**
Customize VLAN interface and subnet in [`deploy/networking/multus-vlan-nad.yaml`](deploy/networking/multus-vlan-nad.yaml) and apply per workspace namespace.

### Step 3: Install Dell PowerStore CSI on MicroK8s

1. Prepare Ubuntu MicroK8s worker nodes (`nvme-tcp` kernel module or `open-iscsi` + `multipath-tools`).
2. Create the `powerstore-config` secret in namespace `csi-powerstore` and install Dell's Helm chart using [`deploy/storage/powerstore-csi-microk8s-values.yaml`](deploy/storage/powerstore-csi-microk8s-values.yaml) (which explicitly sets `kubeletConfigDir: /var/snap/microk8s/common/var/lib/kubelet`):

   ```bash
   helm repo add dell https://dell.github.io/helm-charts
   helm repo update
   helm upgrade --install powerstore dell/csi-powerstore \
     -n csi-powerstore --create-namespace \
     -f deploy/storage/powerstore-csi-microk8s-values.yaml
   ```

3. Replace `<POWERSTORE_GLOBAL_ID>` and apply the `StorageClass` and `VolumeSnapshotClass`:

   ```bash
   kubectl apply -f deploy/storage/powerstore-storageclass.yaml
   kubectl apply -f deploy/storage/powerstore-volumesnapshotclass.yaml
   ```

### Step 4: Deploy Redis Session Store & Eclipse Che (`CheCluster`)

1. Create the Entra ID OIDC client secret in `eclipse-che`:

   ```bash
   kubectl create namespace eclipse-che
   kubectl create secret generic che-entra-oidc-secret -n eclipse-che \
     --from-literal=oAuthSecret='<AZURE_ENTRA_CLIENT_SECRET>'
   kubectl label secret che-entra-oidc-secret -n eclipse-che \
     app.kubernetes.io/part-of=che.eclipse.org
   ```

2. Deploy the Redis session store so `oauth2-proxy` stores Entra ID JWT sessions server-side:

   ```bash
   kubectl apply -f deploy/che/redis-session-store.yaml
   ```

3. Customize placeholders (`<CHE_DOMAIN>`, `<AZURE_ENTRA_TENANT_ID>`, `<CHE_APP_CLIENT_ID>`, `<OID-COPILOT-ENTERPRISE>`) in [`deploy/che/checluster-microk8s.yaml`](deploy/che/checluster-microk8s.yaml) (also mirrored in `elazzi/che-operator/config/samples/microk8s-enterprise/`) and apply:

   ```bash
   kubectl apply -f deploy/che/checluster-microk8s.yaml
   ```

### Step 5: Deploy the MicroK8s Extensions Suite (`che-extensions`)

1. Provision the Ed25519 SSH User CA secret (`che-ssh-ca-key`) and webhook TLS certificate (`che-policy-webhook-tls`) in namespace `che-extensions`, and distribute the CA public key to workspace pods via a ConfigMap labeled `controller.devfile.io/mount-to-devworkspace: "true"`.
2. Customize Entra ID group OIDs and enterprise GitHub domains across `deploy/extensions/*.yaml`, then deploy via Kustomize:

   ```bash
   kubectl apply -k deploy/extensions/
   ```

### Step 6: Enforce Zero-Trust Workspace NetworkPolicies

Apply [`deploy/networking/zero-trust-workspace-netpol.yaml`](deploy/networking/zero-trust-workspace-netpol.yaml) to every provisioned user namespace (`<username>-che`) via namespace automation (e.g., Kyverno generate rule):

```bash
kubectl apply -n alice-che -f deploy/networking/zero-trust-workspace-netpol.yaml
```

This enforces:
- **Ingress:** TCP `2222` (`che-agent` SSH) ONLY from corporate workstation/VPN CIDRs; TCP `3030`/`3100` ONLY from `eclipse-che` (`che-gateway`); zero cross-user pod lateral traffic.
- **Egress:** Cluster DNS, `che-lifecycle-controller:8090`, internal corporate Git/artifact CIDRs, and `che-copilot-egress-proxy:3128` **ONLY** for pods stamped `ai.che.eclipse.org/copilot-access: "true"` by `che-policy-webhook`. Direct internet LLM egress is blocked at L3/L4.

---

## Windows Developer Onboarding (Dual VS Code + Copilot Enterprise)

### IT / Intune Policy Deployment
Push [`deploy/windows/vscode-enterprise-policy.json`](deploy/windows/vscode-enterprise-policy.json) via Windows Intune or GPO so Native Microsoft VS Code permits `github.copilot`, `github.copilot-chat`, and `ms-vscode-remote.remote-ssh`, pins `github-enterprise.uri`, and blocks unauthorized third-party AI coding extensions.

### Developer Quickstart (PowerShell)
Distribute `bin/che-ssh-auth.exe` and [`deploy/windows/setup-windows-ssh.ps1`](deploy/windows/setup-windows-ssh.ps1) to Windows workstations:

```powershell
.\deploy\windows\setup-windows-ssh.ps1 `
    -Workspace java-api-dev `
    -HostName 10.220.42.17 `
    -CaUrl https://che.corp.example.com/ssh-ca `
    -EntraTenantId "<AZURE_ENTRA_TENANT_ID>" `
    -EntraClientId "<CHE_APP_CLIENT_ID>" `
    -OpenVSCode
```

Developers can also click **"Open in Windows VS Code (Remote-SSH)"** directly from `elazzi/che-dashboard` or continue using **Browser VS Code (`che-code`)** against the exact same running workspace pod and PowerStore PVC.

> **Note on Browser VS Code & GitHub Copilot Enterprise:** `che-code` is Code-OSS connected to OpenVSX. Because Microsoft does not publish `GitHub.copilot` on OpenVSX, use **Native Windows VS Code (`Remote - SSH`)** for full official GitHub Copilot Enterprise inline completions and Copilot Chat, while keeping `che-code` in browser for zero-install editing and terminal workflows.

---

## Turnkey MicroK8s Bootstrap, E2E Tests & CI

- **Generate Webhook TLS, HMAC Stamp & OpenSSH User CA Secrets:**
  ```bash
  ./scripts/generate-webhook-certs.sh
  ```
- **Render Production Cluster Configs from One Env File:**
  ```bash
  cp deploy/config.env.example cluster.env   # fill in Entra Tenant/Group OIDs, BGP CIDRs, GHE domain, PowerStore SC
  ./scripts/render-cluster-config.sh cluster.env ./rendered
  ```
- **Build & Push Container Images + Windows CLI Release:**
  ```bash
  IMAGE_REGISTRY=ghcr.io/elazzi IMAGE_TAG=v0.1.0 PUSH=true ./scripts/build-push-images.sh
  ```
- **Automatic Zero-Trust NetworkPolicies & CoreDNS Workspace Resolution:**
  - [`deploy/networking/kyverno-workspace-netpol-policy.yaml`](deploy/networking/kyverno-workspace-netpol-policy.yaml) auto-provisions SSH + Copilot-only egress `NetworkPolicy` objects into every new `<user>-che` namespace.
  - [`deploy/networking/coredns-workspace-zone.yaml`](deploy/networking/coredns-workspace-zone.yaml) serves live `<ws>.<user>.ws.che.corp -> <routable-ipv4>` records written by `che-pod-sync`.
- **One-Command MicroK8s Install & PowerStore Snapshot Helpers:**
  ```bash
  ./scripts/install-microk8s.sh
  ./scripts/snapshot-workspace.sh alice-che java-api-dev
  ```
- **Live Routable IPv4 Pod Sync (`che-pod-sync`):** Watches running `DevWorkspace` pods (Calico BGP `status.podIP` or Multus `network-status` IPv4), patches `ssh.che.eclipse.org/*` annotations onto `DevWorkspace` CRs (lighting up the **"Open in Windows VS Code"** action in `elazzi/che-dashboard`), updates the CoreDNS hosts ConfigMap (`che-ws-dns-hosts`), and pushes live `podIP -> {workspace, actor}` mappings to `che-copilot-egress-proxy` for SIEM audit attribution.
- **Companion Fork Pull Requests (Merged to `main`):**
  - `elazzi/che-dashboard`: https://github.com/elazzi/che-dashboard/pull/1 (merged)
  - `elazzi/che-operator`: https://github.com/elazzi/che-operator/pull/1 (merged)

---

## Operations & Compliance Audit

- **Activity & Autostop:** `che-agent` records SSH `exec`/`shell`/`direct-tcpip` traffic alongside `che-code`'s `/activity/tick` calls and posts unified heartbeats to `che-lifecycle-controller` (`POST /v1/activity`). Idle workspaces are cleanly stopped via `DevWorkspace.spec.started = false` with `controller.devfile.io/stopped-by: inactivity`.
- **Structured Audit Trail:** `che-policy-webhook`, `che-ssh-ca`, `che-copilot-egress-proxy`, and `che-lifecycle-controller` emit structured JSONL audit events (`template.denied`, `workspace.admitted`, `copilot.label.assigned`, `ssh.cert.issued`, `copilot.egress.allowed`, `copilot.egress.denied`, `workspace.autostop`) to stdout and/or the central audit sink for SIEM ingestion.

---

## License

Licensed under the [Eclipse Public License 2.0 (EPL-2.0)](LICENSE).
