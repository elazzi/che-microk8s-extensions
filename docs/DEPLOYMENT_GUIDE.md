<!-- SPDX-License-Identifier: EPL-2.0 -->

# Deployment Catalog & Step-by-Step Guide (`v2.0.1`)

This guide documents **everything that can be deployed** from `elazzi/che-microk8s-extensions` (`v2.0.1`) and **how to deploy it** across all four supported topologies—from a 30-second laptop sandbox without Kubernetes up to a 300-developer × 50-million-LOC high-availability enterprise cluster.

> **Deploying Full-Scale On-Premises (`300` Users × `50M-LOC`)?** Follow the dedicated **[On-Premises Enterprise Administrator Deployment Manual (`ONPREM_ENTERPRISE_ADMIN_GUIDE.md`)](ONPREM_ENTERPRISE_ADMIN_GUIDE.md)** for the bare-metal hardware BOM, firewall matrix, external NVMe `etcd` quorum, Calico eBGP, Dell PowerStore CSI thin-clones, and 12-point Site Acceptance Test (SAT).

---

## Visual Infographics

### 1. What Can Be Deployed — 5-Layer Clean-Room Enterprise Stack

![What Can Be Deployed — 5-Layer Enterprise Stack](assets/deployable-stack-v200.svg)

### 2. How to Deploy — 4 Supported Topologies & 5-Step Rollout Pipeline

![How to Deploy — 4 Supported Deployment Topologies](assets/deployment-topologies-v200.svg)

### 3. On-Premises Full-Scale Datacenter Topology, Rollout Roadmap, Zero-Trust Firewall & `50M-LOC` Storage (`v2.0.1`)

![On-Premises Datacenter Topology & Hardware BOM](assets/onprem-1-datacenter-bom.jpg)

![7-Phase Enterprise Administrator Rollout Roadmap & 12-Point SAT Gate](assets/onprem-2-rollout-roadmap.jpg)

![Zero-Trust Network, Firewall Matrix & 4-Layer AI Governance](assets/onprem-3-zerotrust-security.jpg)

![50M-LOC Monorepo Storage, Thin-Clone Prebuild Pool & Unique Kernel UID Isolation](assets/onprem-4-50mloc-storage.jpg)

---

## Part I — Complete Deployable Component Catalog

Every component is written in clean-room Go (`EPL-2.0`, zero AGPL dependencies) and can be deployed either as a complete turnkey platform or modularly alongside an upstream Eclipse Che `CheCluster`.

### 1. Binaries & Services (`cmd/*`)

| Binary | Default Port(s) | K8s Manifest / Script | HA Scaling (`v2.0.0`) | Role & Capabilities |
| :--- | :--- | :--- | :--- | :--- |
| `che-console` | `:18088` (HTTP / TLS 1.3) | Gateway Deployment / `systemd` | `2+` stateless replicas (shared `.signing.key` + `oidc.enc`/`saml.enc`) | Enterprise Admin & Developer SPA portal, Entra ID OIDC (`PKCE S256`), zero-dep SAML 2.0 SP, owner-checked `/ide/<ws>/` Browser VS Code HTTP+WS proxy, `/v1/bootstrap`, and `EventSource` SSE live delta push. |
| `che-lifecycle-controller` | `:8090` / `:18090` | `deploy/extensions/lifecycle-controller.yaml` | `3+` replicas on PostgreSQL 16 (`che_kv_state` CAS + `che_leader_leases`) | Core control plane: per-user `<user>-che` Namespaces, `ResourceQuota`, dedicated RWO PVCs, PowerStore `VolumeSnapshot` thin-clone leasing (`MaxClones: 32`), Templates/Presets, Quotas, SCIM 2.0 (`/scim/v2/*`), Groups, idle autostop, cron autostart, SIEM JSONL audit, and 10 MCP tools (`/v1/mcp`). |
| `che-ssh-ca` | `:8080` | `deploy/extensions/ssh-ca.yaml` | `2+` stateless replicas (`Secret/che-ssh-ca-signing-key`) | Validates RS256 Entra ID OIDC JWTs against JWKS and signs 8-hour `ssh-ed25519-cert-v01@openssh.com` user certificates carrying the caller's UPN and Entra group OIDs. |
| `che-ssh-relay` | `:8092` | `deploy/extensions/ssh-relay.yaml` | `3+` stateless replicas | Horizontally scalable HTTP `101 Upgrade` (`che-ssh-relay/v1`) wildcard SSH multiplexer for off-VPN / NAT clients (`TCP_NODELAY` + `64 KiB` `sync.Pool` buffers). |
| `che-agent` | `:2222` (SSH), `:13333` (HTTP) | Provisioned per workspace Pod (`<user>-che`) | `1` dedicated non-root Pod per workspace (`UID 100000..599999`) | In-workspace Ed25519 certificate-only SSH/SFTP server, `direct-tcpip` forwarding for VS Code `Remote - SSH`, 50M-LOC Git/watcher bootstrapper (`feature.manyFiles=true`, `core.fsmonitor=true`), and unified SSH + Browser IDE activity reporter. |
| `che-policy-webhook` | `:8443` (mTLS) | `deploy/extensions/policy-webhook.yaml` | `2+` replicas + `PodAntiAffinity` | Mutating & Validating Admission Webhook enforcing `--require-catalog-template=true` default-deny RBAC, Entra group template ACLs, BYO AI key blocking, and HMAC-signed `ai.che.eclipse.org/copilot-access` pod labels. |
| `che-copilot-egress-proxy` | `:3128` | `deploy/extensions/copilot-egress-proxy.yaml` | `3` replicas + `PodDisruptionBudget` (`minAvailable: 2`) | L7 HTTP `CONNECT` firewall (`64 KiB` pooled buffers) permitting exclusively GitHub Copilot Enterprise and licensed `*.ghe.com` domains. |
| `che-pod-sync` | `:8095` | `deploy/extensions/pod-sync.yaml` | `1` reconciler Deployment | Synchronizes Calico BGP / Multus routable Pod IPv4 addresses onto workspace annotations, CoreDNS (`che-ws-dns-hosts`), and Copilot proxy attribution. |
| `che-ssh-auth` / `.exe` | Client CLI | Release tarball / `.exe` + `deploy/windows/setup-windows-ssh.ps1` | Developer workstation CLI (Linux, macOS, Windows) | Acquires Entra ID OIDC token, mints 8h SSH cert, configures `~/.ssh/config` `Host che.*`, and runs `stdio --auto-direct` (`300 ms` Calico BGP `PodIP:2222` fast-path with HTTP `Upgrade` relay fallback). |
| `che-local-oidc` | `:18085` | `scripts/deploy-local.sh` | Tier 1 local sandbox only | Self-contained offline RS256 OIDC Discovery, JWKS, and JWT issuer for local evaluation and CI tests. |

### 2. Kubernetes Manifest Bundles & Packaging (`deploy/*` & `charts/*`)

- **Helm Chart (`charts/che-microk8s-extensions` `2.0.0`):** Single-command Helm deployment parameterized via `values.yaml`.
- **Kustomize Control-Plane Overlay (`deploy/extensions/`):** `namespace-and-rbac.yaml`, `lifecycle-controller.yaml`, `ssh-ca.yaml`, `ssh-relay.yaml`, `policy-webhook.yaml`, `copilot-egress-proxy.yaml`, `pod-sync.yaml`, `sample-templates.yaml`.
- **Dell PowerStore CSI Storage (`deploy/storage/`):** `powerstore-csi-microk8s-values.yaml` (MicroK8s `/var/snap/microk8s/common/var/lib/kubelet` path), `powerstore-storageclass.yaml` (`powerstore-ext4`), `powerstore-volumesnapshotclass.yaml` (`powerstore-snapclass`).
- **Networking & Zero-Trust Policy (`deploy/networking/`):** `calico-routable-ippool.yaml`, `multus-vlan-nad.yaml`, `coredns-workspace-zone.yaml`, `calico-global-workspace-netpol.yaml` (`O(1)` cluster-wide workspace isolation), `zero-trust-workspace-netpol.yaml`, `kyverno-workspace-netpol-policy.yaml`.
- **50M-LOC Kernel & Control-Plane HA (`deploy/microk8s/`):** `99-che-50mloc-sysctl.yaml` (`fs.inotify.max_user_watches=4194304`, `vm.max_map_count=1048576`), `external-etcd-ha.md`, `kube-apiserver-oidc.conf.example`.
- **Templates, Modules & Upstream Che (`deploy/templates/`, `deploy/modules/`, `deploy/che/`):** `enterprise-templates.yaml`, `catalog.yaml`, `checluster-microk8s.yaml`, `redis-session-store.yaml`.
- **Monitoring & Windows Enterprise Policy (`deploy/monitoring/`, `deploy/windows/`):** `servicemonitor.yaml`, `prometheus-rules.yaml`, `grafana-dashboard-che-microk8s.json`, `setup-windows-ssh.ps1`, `vscode-enterprise-policy.json`.

---

## Part II — Topology Selection Matrix

| Dimension | Tier 1: Local Sandbox | Tier 2: Private VPN Lab | Tier 3: Enterprise MicroK8s | Tier 4: 300-User × 50M-LOC HA |
| :--- | :--- | :--- | :--- | :--- |
| **Developers** | `1–3` | `5–25` | `25–100` | `100–300` (`~180–210` concurrent) |
| **Hardware BOM** | `2 vCPU`, `1 GiB RAM` | `1` VM (`4–8 vCPU`, `8–32 GiB`) | `3–6` nodes (`64–256 vCPU`) | `3` CP + `12–16` workers (`384+ vCPU`, `1.5–2 TiB RAM`) |
| **Kubernetes Store** | None (host processes) | MicroK8s `dqlite` | 3-node MicroK8s HA | External 3-node NVMe `etcd` |
| **Control-Plane DB** | `--database-mode file` | PostgreSQL 16 PVC | PostgreSQL 16 HA | PostgreSQL 16 HA + `che_leader_leases` (`3+` replicas) |
| **Workspace Storage** | Host folder | `microk8s-hostpath` RWO PVCs | Dell PowerStore CSI (`powerstore-ext4`) | NVMe PowerStore CSI + `MaxClones: 32` thin-clone pool |
| **Identity** | `che-local-oidc` + local | Local + Entra OIDC / SAML | Entra ID OIDC + SAML 2.0 + SCIM | Entra ID OIDC + SAML 2.0 + SCIM + Service Accounts |
| **SSH Path** | Loopback relay | OpenVPN `tun` + `--auto-direct` / Relay | Calico BGP `--auto-direct` + Relay | Calico BGP direct `PodIP:2222` + `3x` `che-ssh-relay` |

---

## Part III — Step-by-Step Deployment Runbooks

### 1. Tier 1 — Zero-Kubernetes Local Sandbox (`30 Seconds`)

```bash
git clone https://github.com/elazzi/che-microk8s-extensions.git
cd che-microk8s-extensions

# Build binaries offline and launch local OIDC, SSH CA, Lifecycle Controller, Agent, and Console
./scripts/deploy-local.sh start

# Inspect running processes and verify portal health on http://127.0.0.1:18088
./scripts/deploy-local.sh status
curl -fsS http://127.0.0.1:18088/healthz
```

Stop cleanly when done via `./scripts/deploy-local.sh stop`.

---

### 2. Tier 2 — Single-Node Private VPC + Client VPN MicroK8s Lab

#### Option A — Turnkey AWS Terraform / OpenTofu Module (Recommended)

Provision the entire isolated AWS VPC (`10.50.0.0/16`), pure-Terraform mutual-TLS PKI + AWS Client VPN (`UDP 443`, ready-to-connect `.ovpn`), IMDSv2 hop-limit `1` Ubuntu 24.04 node (`PublicIP: None`), MicroK8s `1.31/stable`, PostgreSQL 16 HA PVC, and hardened `v2.0.1` services automatically via **[`terraform/aws-private-vpn-lab/`](../terraform/aws-private-vpn-lab/)** (full architecture & runbook in **[TERRAFORM_AWS_LAB.md](TERRAFORM_AWS_LAB.md)**):

```bash
cd terraform/aws-private-vpn-lab
cp terraform.tfvars.example terraform.tfvars
terraform init && terraform apply   # (or: tofu init && tofu apply)

# Connect mutual-TLS OpenVPN, configure Host che.* SSH relay, and run 8-check live verifier:
sudo openvpn --config "$(terraform output -raw ovpn_config_path)"
./scripts/onboard-workstation.sh
./scripts/verify-lab.sh
```

#### Option B — Bootstrap an Existing Private Ubuntu 24.04 VM

```bash
# 1. Install MicroK8s on a private Ubuntu 24.04 LTS VM (no public IP; reachable via OpenVPN / Client VPN)
sudo snap install microk8s --classic --channel=1.31/stable
sudo microk8s status --wait-ready
sudo microk8s enable dns storage ingress rbac

# 2. Apply 50M-LOC kernel watcher & mmap limits
sudo tee /etc/sysctl.d/99-che-50mloc.conf >/dev/null <<'EOF'
fs.inotify.max_user_watches = 4194304
fs.inotify.max_user_instances = 16384
fs.inotify.max_queued_events = 262144
vm.max_map_count = 1048576
EOF
sudo sysctl --system

# 3. Extract v2.0.0 release binaries
curl -fsSL https://github.com/elazzi/che-microk8s-extensions/releases/download/v2.0.0/che-microk8s-extensions-v2.0.0-linux-amd64.tar.gz -o /tmp/che-v2.0.0.tar.gz
sudo mkdir -p /opt/che-microk8s/bin
sudo tar -xzf /tmp/che-v2.0.0.tar.gz --strip-components=1 -C /opt/che-microk8s/bin

# 4. Deploy with PostgreSQL 16 state and --lab-resource-cap=true (fits multiple pods on an 8–16 GiB VM)
export CHE_DATABASE_MODE=postgres
export CHE_DATABASE_URL="postgres://che:<STRONG_PASSWORD>@127.0.0.1:15432/che_controlplane?sslmode=disable"
export CHE_WORKSPACE_STORAGE_CLASS=microk8s-hostpath
export CHE_LAB_RESOURCE_CAP=true
./scripts/install-microk8s.sh
```

---

### 3. Tier 3 — Production Multi-Node Ubuntu MicroK8s + Entra ID + Dell PowerStore CSI

```bash
# 1. (Optional) Build and push container images to your enterprise registry
REGISTRY=ghcr.io/elazzi TAG=v2.0.0 ./scripts/build-push-images.sh

# 2. Configure cluster.env and render + validate all 72 manifests
cp deploy/config.env.example cluster.env
$EDITOR cluster.env
./scripts/render-cluster-config.sh cluster.env ./rendered
./scripts/microk8s-preflight.sh

# 3. Install Dell PowerStore CSI driver & StorageClass / VolumeSnapshotClass
helm upgrade --install powerstore dell/csi-powerstore \
  -n csi-powerstore --create-namespace \
  -f rendered/storage/powerstore-csi-microk8s-values.yaml
microk8s kubectl apply -f rendered/storage/powerstore-storageclass.yaml
microk8s kubectl apply -f rendered/storage/powerstore-volumesnapshotclass.yaml
microk8s kubectl apply -f rendered/networking/calico-routable-ippool.yaml
microk8s kubectl apply -f rendered/networking/coredns-workspace-zone.yaml

# 4. Deploy control plane via Helm chart (or ./scripts/install-microk8s.sh)
helm upgrade --install che-extensions charts/che-microk8s-extensions \
  --namespace che-extensions --create-namespace \
  --set image.registry=ghcr.io/elazzi \
  --set image.tag=v2.0.0 \
  --set entraID.tenantID="${AZURE_ENTRA_TENANT_ID}" \
  --set entraID.clientID="${CHE_APP_CLIENT_ID}" \
  --set copilotProxy.enterpriseDomains[0]="${GHE_ENTERPRISE_DOMAIN}" \
  --set lifecycle.workspaceStorageClass=powerstore-ext4

# 5. Generate webhook TLS + Ed25519 SSH CA secrets and load template catalog
./scripts/generate-webhook-certs.sh
microk8s kubectl apply -f rendered/templates/enterprise-templates.yaml
microk8s kubectl apply -f rendered/modules/catalog.yaml
```

---

### 4. Tier 4 — 300-Developer × 50M-LOC High-Availability Cluster

> **Dedicated Datacenter Runbook:** For the complete hardware BOM, IPAM/firewall matrix, Harbor air-gapped mirroring, external 3-node NVMe `etcd`, 2-node HA PostgreSQL 16, Dell PowerStore NVMe-TCP/iSCSI multipath, Calico eBGP ToR peering, Intune/GPO workstation rollout, and 12-point Site Acceptance Test (SAT), follow **[ONPREM_ENTERPRISE_ADMIN_GUIDE.md](ONPREM_ENTERPRISE_ADMIN_GUIDE.md)**.

1. **External 3-Node NVMe `etcd` & Scale Preflight:**
   Configure external `etcd` per [deploy/microk8s/external-etcd-ha.md](../deploy/microk8s/external-etcd-ha.md) and run:
   ```bash
   ./scripts/microk8s-preflight.sh --scale-300
   ```
2. **Worker-Node 50M-LOC Kernel Sysctl DaemonSet & `O(1)` Calico GlobalNetworkPolicy:**
   ```bash
   microk8s kubectl apply -f deploy/microk8s/99-che-50mloc-sysctl.yaml
   microk8s kubectl apply -f deploy/networking/calico-global-workspace-netpol.yaml
   ```
3. **PostgreSQL 16 HA + 3-Replica Lifecycle Controller, Stateless SSH Relay & Copilot Proxy:**
   ```bash
   microk8s kubectl create namespace che-extensions --dry-run=client -o yaml | microk8s kubectl apply -f -
   microk8s kubectl -n che-extensions create secret generic che-controlplane-db \
     --from-literal=CHE_DATABASE_MODE=postgres \
     --from-literal=CHE_DATABASE_URL="postgres://che:<PASS>@postgres-ha.che-extensions.svc:5432/che_controlplane?sslmode=require" \
     --from-literal=CHE_AGENT_EXECUTION_MODE=in-pod \
     --from-literal=CHE_LAB_RESOURCE_CAP=false

   microk8s kubectl apply -k rendered/extensions
   ./scripts/generate-webhook-certs.sh
   ```
4. **Golden PowerStore `VolumeSnapshot` Prebuilds (`MaxClones: 32`):**
   Register golden monorepo snapshots via `POST /api/lifecycle/v1/prebuilds`; `pkg/prebuild` automatically bounds thin-clone fan-out to `32` clones per snapshot across rotated lineages.

---

## Part IV — Workstation Onboarding & Post-Deploy Health Verification

### 1. Developer Workstation Setup (`che-ssh-auth`)

- **Linux / macOS:**
  ```bash
  che-ssh-auth login --ca-url https://ssh-ca.corp.example.com:8080 \
    --tenant-id "<AZURE_ENTRA_TENANT_ID>" --client-id "<CHE_APP_CLIENT_ID>"
  che-ssh-auth config-ssh --wildcard "che.*" \
    --lifecycle-url https://che.corp.example.com --auto-direct
  ssh che.<workspace-name>
  ```
- **Windows 11 (`PowerShell`):**
  ```powershell
  .\deploy\windows\setup-windows-ssh.ps1 `
    -CaUrl "https://ssh-ca.corp.example.com:8080" `
    -TenantId "<AZURE_ENTRA_TENANT_ID>" `
    -ClientId "<CHE_APP_CLIENT_ID>" `
    -SshDomain "che.*"
  ```

### 2. Post-Deployment Verification

```bash
./scripts/verify-live-cluster.sh
curl -fsS https://<che-host>/healthz
curl -fsS https://<che-host>/api/lifecycle/v1/ha/status
curl -fsS https://<ssh-relay-host>:8092/healthz
```

See [RUNBOOK.md](RUNBOOK.md) for Day-2 SSO/SCIM operations and [CURRENT_STATE.md](CURRENT_STATE.md) for the live verification scope vs. physical datacenter gates.
