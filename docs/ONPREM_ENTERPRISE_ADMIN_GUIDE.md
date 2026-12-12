<!-- SPDX-License-Identifier: EPL-2.0 -->

# Enterprise Administrator Manual — Full-Scale On-Premises Deployment (`300` Users × `50M-LOC`, `v2.0.1`)

> **Printable Executive & Site-Acceptance PDF Bundle:** **[`Eclipse-Che-Enterprise-OnPrem-Admin-Manual-v2.0.1.pdf`](Eclipse-Che-Enterprise-OnPrem-Admin-Manual-v2.0.1.pdf)** *(20-page A4 print-ready runbook bundling all visual infographics, BOM/IPAM/firewall tables, copy-paste commands, and the 12-Point Site Acceptance Sign-Off sheet).*

![On-Premises Datacenter Topology & Hardware BOM (300 Users x 50M-LOC)](assets/onprem-1-datacenter-bom.jpg)

![7-Phase Enterprise Administrator Rollout Roadmap & 12-Point Site Acceptance Gate](assets/onprem-2-rollout-roadmap.jpg)

<details>
<summary><strong>Vector VLAN & Port Blueprint (SVG)</strong></summary>

![On-Premises Full-Scale Datacenter Topology (300 Developers x 50M-LOC)](assets/onprem-fullscale-300-datacenter.svg)

</details>

**Target Audience:** Enterprise Infrastructure, Storage (SAN), Network (BGP/Firewall), Identity (Entra ID / SAML / PKI), and Kubernetes Platform Administrators.  
**Target Scale:** **300 named developers (`~180–210` concurrent active workspaces)** working on **50-million-line-of-code (`50M-LOC`) monorepos** on an on-premises bare-metal Ubuntu 24.04 + MicroK8s ecosystem with zero single points of failure (`v2.0.1`, 100% clean-room `EPL-2.0`).

---

## 1. Hardware Bill of Materials (BOM) & Capacity Plan

Sizing assumes **300 named developers**, **65–70% peak concurrency (`~200` active workspaces)**, **8 vCPU / 32–48 GiB RAM** per active 50M-LOC workspace (`clangd` / Rust-Analyzer / Java LS / TypeScript Server + `git fsmonitor`), and **100–150 GiB dedicated `ReadWriteOnce` NVMe block storage** per workspace (retained while stopped).

| Role | Hostname Pattern | Count | Per-Node Minimum Spec | Network & Storage Attachment | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **External `etcd` Quorum** | `etcd-01..03` | `3` | `16 vCPU`, `64 GiB RAM`, `2 × 500 GiB` Local Enterprise NVMe (RAID-1) | `10/25 GbE` Control-Plane VLAN (`10.50.1.0/24`) | Dedicated Kubernetes key-value store (`dqlite` disabled). Sub-2ms `fsync` latency prevents apiserver stalls at `1,000+` pods / `600+` PVCs. |
| **MicroK8s API Control Nodes** | `cp-01..03` | `3` | `16 vCPU`, `64 GiB RAM`, `200 GiB` SSD | `10/25 GbE` Control-Plane VLAN (`10.50.1.0/24`) | Stateless `kube-apiserver`, `kube-controller-manager`, `kube-scheduler` (tainted `NoSchedule` so user builds never starve control-plane CPU). |
| **PostgreSQL 16 HA Pair** | `pg-01..02` | `2` | `16 vCPU`, `32–64 GiB RAM`, `250 GiB` NVMe/SAN | `10/25 GbE` Control-Plane VLAN (`10.50.1.0/24`) | Primary + synchronous standby (`Patroni` / `keepalived` VIP) hosting `che_control_plane` (`che_kv_state` JSONB CAS + `che_leader_leases`). |
| **Bare-Metal Compute Workers** | `worker-01..16` | `12–16` | `48–64 vCPU`, `192–256 GiB RAM`, `200 GiB` OS SSD | Dual `25/100 GbE` (LACP/BGP Data VLAN + Dedicated SAN Multipath VLAN) | Aggregates **`576–1,024 vCPU`** and **`2.3–4.0 TiB RAM`** (`~14–18` active 50M-LOC workspaces per worker with N+2 maintenance headroom). |
| **All-Flash Block SAN** | Dell PowerStore (1200T/3200T+) | `1` HA Appliance (Dual Node) | **`35–45 TiB` usable NVMe**, `>= 150,000` 4K random IOPS | Dual-fabric `25/100 GbE` NVMe-TCP (`:4420`) or iSCSI (`:3260`) | Provisions 300 dedicated `powerstore-ext4` RWO PVCs + array-offloaded zero-copy `VolumeSnapshot` thin-clones (`MaxClones: 32` per golden lineage). |
| **L4/L7 Load Balancer** | F5 BIG-IP / HAProxy / MetalLB | `1` HA Pair | `8 vCPU`, `16 GiB RAM` | Campus Edge <-> Cluster VLAN | Terminates/forwards corporate VIPs (`che.corp.internal:443`, `ssh-ca.corp.internal:8080`, `relay.corp.internal:8092`, `k8s-api.corp.internal:16443`). |

---

## 2. Network Subnets, DNS Records & Firewall Port Matrix

![Zero-Trust Network, Firewall Matrix, Loopback Control-Plane & 4-Layer AI Governance](assets/onprem-3-zerotrust-security.jpg)

### 2.1 Reference IPAM & Required Corporate DNS Records

| Network / Record | Example CIDR / Target | Notes |
| :--- | :--- | :--- |
| **Developer Workstation / Campus / VPN Subnets** | `10.10.0.0/16` (`CORP_WORKSTATION_CIDR`) | Windows 11, macOS, and Linux developer machines. |
| **Control-Plane & Stateful Services VLAN** | `10.50.1.0/24` | `etcd-01..03` (`.11–.13`), `cp-01..03` (`.21–.23`), `pg-01..02` (`.31–.32`, VIP `.30`). |
| **MicroK8s Compute Worker Node VLAN** | `10.50.10.0/24` | `worker-01..16` (`.101–.116`), Top-of-Rack BGP routers (`10.200.0.1`, `10.200.0.2`). |
| **Calico Routable Workspace Pod CIDR (Non-NAT)** | `10.220.0.0/16` (`CALICO_ROUTABLE_CIDR`) | Advertised by workers (`ASN 64512`) to ToR switches (`ASN 64500`) via eBGP (`/26` blocks). |
| **Dedicated SAN Storage Multipath VLANs** | `172.18.10.0/24`, `172.18.20.0/24` | Non-routed L2 storage fabric (`MTU 9000` jumbo frames) between workers and PowerStore target ports. |
| **`che.corp.internal` (A Record -> LB VIP)** | `10.50.0.10` | Routes HTTPS `:443` to `che-console` (`:18088`, Web Portal, SSE `/v1/events/stream`, and `/ide/<ws>/` Browser VS Code). |
| **`ssh-ca.corp.internal` (A Record -> LB VIP)** | `10.50.0.11` | Routes HTTPS `:8080` to `che-ssh-ca` (8-hour OpenSSH Ed25519 user certificate issuance). |
| **`relay.corp.internal` (A Record -> LB VIP)** | `10.50.0.12` | Routes HTTPS/TCP `:8092` to 3-replica stateless `che-ssh-relay` (fallback for off-BGP/NAT clients). |
| **`*.ws.che.corp` (Optional CoreDNS Delegation)** | Forwarded to Cluster CoreDNS VIP | Enables human-readable `<ws>.<user>.ws.che.corp` resolution (`deploy/networking/coredns-workspace-zone.yaml`). |

### 2.2 Mandatory Firewall Rules

| Source | Destination | Protocol / Port | Action | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `10.10.0.0/16` (Workstations) | `che.corp.internal`, `ssh-ca`, `relay` VIPs | `TCP 443, 8080, 8092` | **ALLOW** | Enterprise Portal, Browser IDE WebSocket, OpenSSH CA cert minting, and Stateless SSH Relay. |
| `10.10.0.0/16` (Workstations) | `10.220.0.0/16` (Workspace Pod IPPool) | `TCP 2222` | **ALLOW** | Direct L3 Calico BGP Native VS Code `Remote - SSH` (`che-ssh-auth --auto-direct`). |
| `10.220.0.0/16` (Workspace Pods) | `10.220.0.0/16` (Other Workspace Pods) | `ANY` | **DENY** | Enforced by `deploy/networking/calico-global-workspace-netpol.yaml` (`notNets: [10.220.0.0/16]`) — zero lateral movement. |
| `worker-01..16` | ToR BGP Routers (`10.200.0.1`, `.2`) | `TCP 179` | **ALLOW** | Calico eBGP route advertisement (`ASN 64512 <-> 64500`). |
| `cp-01..03` | `etcd-01..03` (and `etcd <-> etcd`) | `TCP 2379, 2380` | **ALLOW** | mTLS `kube-apiserver -> etcd` client (`:2379`) and `etcd` raft peer (`:2380`) traffic. |
| `che-extensions` Pods | `pg-vip.corp.internal` (`10.50.1.30`) | `TCP 5432` | **ALLOW** | TLS PostgreSQL 16 control-plane state (`che_kv_state`) & leader election (`che_leader_leases`). |
| `worker-01..16` (SAN NICs) | Dell PowerStore Storage Ports + Mgmt API | `TCP 4420, 8009` (NVMe) / `3260` (iSCSI), `443` (REST) | **ALLOW** | Block volume attach/multipath + CSI `VolumeSnapshot` provisioning. |
| `che-console` & `che-ssh-ca` | Entra ID (`login.microsoftonline.com`) / ADFS | `TCP 443` | **ALLOW** | OIDC Discovery, JWKS public keys, token exchange, and SAML IdP metadata. |
| Entra ID SCIM Service / IdP | `che.corp.internal` (`/api/lifecycle/scim/v2/*`) | `TCP 443` | **ALLOW** | Inbound SCIM 2.0 user/group provisioning and instant active-session revocation. |
| `che-copilot-egress-proxy` Pods | `api.githubcopilot.com`, `*.ghe.com` | `TCP 443` | **ALLOW** | **Sole** external AI egress path. Block direct outbound internet `:443` from `10.220.0.0/16` at the perimeter firewall. |

---

## 3. Corporate PKI Certificates & Private Registry Mirroring (Air-Gapped Ready)

### 3.1 Provision Corporate TLS 1.3 Certificates
Request X.509 server certificates signed by your Corporate Root/Intermediate CA (`RSA >= 2048` or `ECDSA P-256`, TLS 1.3):
1. **Portal & Relay Certificate:** `SAN = DNS:che.corp.internal, DNS:relay.corp.internal, DNS:ssh-ca.corp.internal` (`portal-tls.crt`, `portal-tls.key`, plus `corp-root-ca.crt`).
2. **`etcd` mTLS Certificates:** Dedicated `etcd-ca.crt`, peer/server certs for `etcd-01..03`, and client cert `apiserver-etcd-client.crt`/`.key` for `cp-01..03`.
3. **PostgreSQL TLS Certificate:** Server cert for `pg-vip.corp.internal` (`pg-01`, `pg-02`) signed by `corp-root-ca.crt`.

### 3.2 Mirror `v2.0.1` Images & Artifacts into Corporate Harbor / Artifactory

```bash
git clone --branch v2.0.1 https://github.com/elazzi/che-microk8s-extensions.git
cd che-microk8s-extensions

# 1. Run offline Go -race & manifest verification gate before publishing
GOPROXY=off make check

# 2. Build & push all 8 digest-pinned distroless/Alpine runtime images (never use :latest)
IMAGE_REGISTRY="registry.corp.internal/che" IMAGE_TAG="v2.0.1" PUSH="true" \
  ./scripts/build-push-images.sh

# 3. Mirror required infrastructure & workspace template base images into Harbor
for img in \
  registry.k8s.io/pause:3.10 \
  registry.k8s.io/coredns/coredns:v1.15.0 \
  registry.k8s.io/ingress-nginx/controller:v1.15.1 \
  busybox:1.37.0 \
  postgres:16.16-alpine \
  redis:7.4.9-alpine \
  quay.io/devfile/universal-developer-image:ubi9-latest; do
  docker pull "${img}"
  docker tag "${img}" "registry.corp.internal/mirror/${img#*/}"
  docker push "registry.corp.internal/mirror/${img#*/}"
done
```

Host `che-microk8s-extensions-v2.0.1-linux-amd64.tar.gz`, `che-ssh-auth-v2.0.1-windows-amd64.exe`, and `SHA256SUMS` on an internal HTTPS artifact share for MDM/GPO workstation distribution.

---

## 4. Bare-Metal Ubuntu 24.04 LTS OS Hardening, `50M-LOC` Sysctls & SAN Multipath

Execute on **all** `cp-01..03` and `worker-01..16` nodes before installing MicroK8s:

```bash
# 1. Disable swap permanently (mandatory for deterministic 32–64 GiB workspace memory QoS)
sudo swapoff -a
sudo sed -i '/\sswap\s/s/^/#/' /etc/fstab

# 2. Trust Corporate Root CA OS-wide
sudo install -m 0644 corp-root-ca.crt /usr/local/share/ca-certificates/corp-root-ca.crt
sudo update-ca-certificates

# 3. Apply 50M-LOC monorepo kernel sysctls (4.19M inotify watches per unique workspace UID)
sudo tee /etc/sysctl.d/99-che-50mloc.conf >/dev/null <<'EOF'
fs.inotify.max_user_watches = 4194304
fs.inotify.max_user_instances = 16384
fs.inotify.max_queued_events = 262144
vm.max_map_count = 1048576
fs.file-max = 16777216
net.core.somaxconn = 32768
net.ipv4.ip_forward = 1
EOF
sudo sysctl --system

# 4A. Dell PowerStore SAN Prerequisite — Option 1: NVMe/TCP (Recommended for 50M-LOC IOPS)
sudo apt-get update && sudo apt-get install -y nvme-cli linux-modules-extra-$(uname -r)
sudo modprobe nvme-tcp
echo "nvme-tcp" | sudo tee /etc/modules-load.d/nvme-tcp.conf

# 4B. Dell PowerStore SAN Prerequisite — Option 2: iSCSI + Multipath
sudo apt-get install -y open-iscsi multipath-tools
sudo mpathconf --enable --with_multipathd y 2>/dev/null || true
sudo systemctl enable --now iscsid multipathd
```

**Why Both Unique UIDs & `4,194,304` Watches Are Required:** Linux accounts `fs.inotify.max_user_watches` per real kernel UID per worker node, not per container. `che-lifecycle-controller` (`v2.0.1`) assigns each workspace a deterministic unique UID in `[100000, 599999]`; combining unique UIDs with `fs.inotify.max_user_watches = 4194304` gives every co-located 50M-LOC workspace its own dedicated 4.19M-file watcher budget.

---

## 5. Phase 1 — Deploy External 3-Node NVMe `etcd` Quorum (`etcd-01..03`)

Do **not** use MicroK8s embedded `dqlite` for 300 users (`deploy/microk8s/external-etcd-ha.md`). On each `etcd-01` (`10.50.1.11`), `etcd-02` (`10.50.1.12`), and `etcd-03` (`10.50.1.13`) host with `/var/lib/etcd` mounted on local RAID-1 enterprise NVMe:

```bash
sudo apt-get update && sudo apt-get install -y etcd-server etcd-client
sudo install -d -o etcd -g etcd -m 0700 /etc/etcd/pki /var/lib/etcd
# Copy etcd-ca.crt, server.crt, server.key, peer.crt, peer.key (0600, owned by etcd:etcd) into /etc/etcd/pki/

# Example for etcd-01 (adjust ETCD_NAME and IPs on etcd-02 / etcd-03):
sudo tee /etc/default/etcd >/dev/null <<'EOF'
ETCD_NAME="etcd-01"
ETCD_DATA_DIR="/var/lib/etcd"
ETCD_LISTEN_PEER_URLS="https://10.50.1.11:2380"
ETCD_LISTEN_CLIENT_URLS="https://10.50.1.11:2379,https://127.0.0.1:2379"
ETCD_INITIAL_ADVERTISE_PEER_URLS="https://10.50.1.11:2380"
ETCD_ADVERTISE_CLIENT_URLS="https://10.50.1.11:2379"
ETCD_INITIAL_CLUSTER="etcd-01=https://10.50.1.11:2380,etcd-02=https://10.50.1.12:2380,etcd-03=https://10.50.1.13:2380"
ETCD_INITIAL_CLUSTER_TOKEN="che-etcd-prod-quorum"
ETCD_INITIAL_CLUSTER_STATE="new"
ETCD_QUOTA_BACKEND_BYTES="8589934592"
ETCD_AUTO_COMPACTION_MODE="periodic"
ETCD_AUTO_COMPACTION_RETENTION="1"
ETCD_CLIENT_CERT_AUTH="true"
ETCD_TRUSTED_CA_FILE="/etc/etcd/pki/etcd-ca.crt"
ETCD_CERT_FILE="/etc/etcd/pki/server.crt"
ETCD_KEY_FILE="/etc/etcd/pki/server.key"
ETCD_PEER_CLIENT_CERT_AUTH="true"
ETCD_PEER_TRUSTED_CA_FILE="/etc/etcd/pki/etcd-ca.crt"
ETCD_PEER_CERT_FILE="/etc/etcd/pki/peer.crt"
ETCD_PEER_KEY_FILE="/etc/etcd/pki/peer.key"
EOF

sudo systemctl enable --now etcd

ETCDCTL_API=3 etcdctl \
  --endpoints=https://10.50.1.11:2379,https://10.50.1.12:2379,https://10.50.1.13:2379 \
  --cacert=/etc/etcd/pki/etcd-ca.crt \
  --cert=/etc/etcd/pki/server.crt \
  --key=/etc/etcd/pki/server.key \
  endpoint health -w table
```

---

## 6. Phase 2 — Bootstrap Multi-Node Ubuntu MicroK8s Cluster (`cp-01..03` + `worker-01..16`)

### 6.1 Install & Cut Over Control-Plane Nodes (`cp-01..03`) to External `etcd` + Entra ID OIDC

```bash
sudo snap install microk8s --classic --channel=1.32/stable
sudo microk8s status --wait-ready

# Copy etcd-ca.crt, apiserver-etcd-client.crt, and apiserver-etcd-client.key (0600) into /var/snap/microk8s/current/certs/
sudo tee -a /var/snap/microk8s/current/args/kube-apiserver >/dev/null <<'EOF'
--etcd-servers=https://10.50.1.11:2379,https://10.50.1.12:2379,https://10.50.1.13:2379
--etcd-cafile=/var/snap/microk8s/current/certs/etcd-ca.crt
--etcd-certfile=/var/snap/microk8s/current/certs/apiserver-etcd-client.crt
--etcd-keyfile=/var/snap/microk8s/current/certs/apiserver-etcd-client.key
--oidc-issuer-url=https://login.microsoftonline.com/<AZURE_ENTRA_TENANT_ID>/v2.0
--oidc-client-id=<CHE_APP_CLIENT_ID>
--oidc-username-claim=upn
--oidc-username-prefix=entra:
--oidc-groups-claim=groups
--oidc-groups-prefix=entra-group:
EOF

echo "--bind-address=127.0.0.1" | sudo tee -a /var/snap/microk8s/current/args/kube-controller-manager >/dev/null
echo "--bind-address=127.0.0.1" | sudo tee -a /var/snap/microk8s/current/args/kube-scheduler >/dev/null

sudo snap restart microk8s.daemon-kubelite
sudo snap stop --disable microk8s.daemon-k8s-dqlite
```

Join `cp-02` and `cp-03` via `sudo microk8s add-node` from `cp-01`, enable core addons, patch CVE-clean addon images, and taint control-plane nodes:

```bash
sudo microk8s enable dns rbac ingress
sudo microk8s kubectl -n kube-system set image deploy/coredns coredns=registry.corp.internal/mirror/coredns/coredns:v1.15.0
sudo microk8s kubectl -n ingress set image ds/nginx-ingress-microk8s-controller nginx-ingress-microk8s=registry.corp.internal/mirror/ingress-nginx/controller:v1.15.1

for cp in cp-01 cp-02 cp-03; do
  sudo microk8s kubectl taint nodes "${cp}" node-role.kubernetes.io/control-plane=:NoSchedule --overwrite
done
```

### 6.2 Join Bare-Metal Workers (`worker-01..16`) & Apply Sysctl DaemonSet

```bash
# Run on each worker-01..16 using a join token generated on cp-01:
sudo microk8s join 10.50.1.21:25000/<TOKEN> --worker

# On cp-01:
sudo microk8s kubectl apply -f deploy/microk8s/99-che-50mloc-sysctl.yaml
sudo microk8s kubectl get nodes -o wide
```

---

## 7. Phase 3 — Configure Calico eBGP Routable Pod IPv4 & Zero-Trust GlobalNetworkPolicy

```bash
cp deploy/config.env.example cluster.env
$EDITOR cluster.env   # Set CHE_DOMAIN, IMAGE_REGISTRY=registry.corp.internal/che, IMAGE_TAG=v2.0.1, BGP ASNs/IPs, Entra OIDs
./scripts/render-cluster-config.sh cluster.env ./rendered

# 1. Establish non-NAT routable IPv4 BGP peering with Top-of-Rack switches
sudo microk8s kubectl apply -f rendered/networking/calico-routable-ippool.yaml

# 2. Apply O(1) cluster-wide Calico GlobalNetworkPolicies across all 300+ <user>-<hash8>-che namespaces
sudo microk8s kubectl apply -f rendered/networking/calico-global-workspace-netpol.yaml

# 3. Enable dynamic CoreDNS workspace zone
sudo microk8s kubectl apply -f rendered/networking/coredns-workspace-zone.yaml
```

---

## 8. Phase 4 — Integrate Physical Dell PowerStore CSM CSI & Snapshot Pool

![50M-LOC Monorepo Storage, PowerStore Thin-Clone Prebuild Pool (MaxClones: 32) & Unique Kernel UID Isolation](assets/onprem-4-50mloc-storage.jpg)

**Critical MicroK8s Kubelet Path:** Always pass `deploy/storage/powerstore-csi-microk8s-values.yaml`, which sets `kubeletConfigDir: /var/snap/microk8s/common/var/lib/kubelet` on both CSI controller and node DaemonSets.

```bash
sudo microk8s kubectl create namespace csi-powerstore
cat > /tmp/powerstore-arrays.yaml <<'EOF'
arrays:
  - endpoint: "https://powerstore-mgmt.corp.internal/api/rest"
    globalID: "PS00000000001"
    username: "csi-che-svc"
    password: "<POWERSTORE_SVC_PASSWORD>"
    skipCertificateValidation: false
    isDefault: true
    blockProtocol: "NVME"
EOF
chmod 0600 /tmp/powerstore-arrays.yaml
sudo microk8s kubectl -n csi-powerstore create secret generic powerstore-config \
  --from-file=config=/tmp/powerstore-arrays.yaml
shred -u /tmp/powerstore-arrays.yaml

helm repo add dell https://dell.github.io/helm-charts && helm repo update
helm upgrade --install powerstore dell/csi-powerstore \
  --namespace csi-powerstore \
  -f rendered/storage/powerstore-csi-microk8s-values.yaml

sudo microk8s kubectl apply -f rendered/storage/powerstore-storageclass.yaml
sudo microk8s kubectl apply -f rendered/storage/powerstore-volumesnapshotclass.yaml
```

---

## 9. Phase 5 — Provision Highly Available PostgreSQL 16 (`pg-01..02`)

Configure a 2-node synchronous PostgreSQL `16.16+` cluster (`pg-01`, `pg-02` via `Patroni`, fronted by `pg-vip.corp.internal:5432`, `ssl = on`, `ssl_min_protocol_version = 'TLSv1.3'`, `max_connections = 300`, `shared_buffers = 8GB`, `synchronous_commit = on`) and create the database:

```sql
CREATE ROLE che_ctrl WITH LOGIN PASSWORD '<STRONG_32_BYTE_PASSWORD>';
CREATE DATABASE che_control_plane OWNER che_ctrl;
```

`pkg/store/pgstore.go` automatically executes idempotent schema creation (`che_kv_state` and `che_leader_leases`) on startup and fails closed if PostgreSQL is unreachable.

---

## 10. Phase 6 — Corporate Identity Setup & Full-Scale `v2.0.1` Control-Plane Deployment

### 10.1 Configure Microsoft Entra ID (or SAML 2.0 + SCIM 2.0 IdP)
1. **OIDC (`PKCE S256`):** Web Redirect URI `https://che.corp.internal/auth/oidc/callback`; set **Groups claim** to **Groups assigned to the application** (`Group ID / OID`) to avoid `>200`-group overage omission.
2. **SAML 2.0 SP:** Metadata `https://che.corp.internal/auth/saml/metadata` (ACS `https://che.corp.internal/auth/saml/acs`, RSA-SHA256 XMLDSig).
3. **SCIM 2.0:** Tenant URL `https://che.corp.internal/api/lifecycle/scim/v2` with `SCIM_BEARER_TOKEN`.

### 10.2 Run `--scale-300` Preflight, Create `0600` Secrets & Scale Control Plane to 3-Replica HA

```bash
./scripts/microk8s-preflight.sh --scale-300

sudo microk8s kubectl apply -f rendered/extensions/namespace-and-rbac.yaml
KUBECTL="sudo microk8s kubectl" ./scripts/generate-webhook-certs.sh

TMP_SEC="$(mktemp -d)" && chmod 0700 "${TMP_SEC}"
printf '%s' "postgres://che_ctrl:<PG_PASSWORD>@pg-vip.corp.internal:5432/che_control_plane?sslmode=verify-full" > "${TMP_SEC}/db-url"
openssl rand -hex 32 > "${TMP_SEC}/scim-token"
openssl rand -hex 32 > "${TMP_SEC}/agent-hb-token"

sudo microk8s kubectl -n che-extensions patch secret che-control-plane-secrets --type merge -p "{
  \"stringData\": {
    \"database-url\": \"$(cat "${TMP_SEC}/db-url")\",
    \"scim-bearer-token\": \"$(cat "${TMP_SEC}/scim-token")\",
    \"agent-heartbeat-token\": \"$(cat "${TMP_SEC}/agent-hb-token")\"
  }
}"
sudo microk8s kubectl -n che-extensions create secret tls che-portal-tls \
  --cert=portal-tls.crt --key=portal-tls.key \
  --dry-run=client -o yaml | sudo microk8s kubectl apply -f -
rm -rf "${TMP_SEC}"

sudo microk8s kubectl apply -k rendered/extensions
KUBECTL="sudo microk8s kubectl" ./scripts/generate-webhook-certs.sh

sudo microk8s kubectl -n che-extensions set env deploy/che-lifecycle-controller \
  CHE_DATABASE_MODE=postgres \
  CHE_AGENT_EXECUTION_MODE=in-pod \
  CHE_LAB_RESOURCE_CAP=false \
  CHE_WORKSPACE_STORAGE_CLASS=powerstore-ext4
sudo microk8s kubectl -n che-extensions patch deploy che-lifecycle-controller --type merge -p '
{
  "spec": {
    "replicas": 3,
    "strategy": {"type": "RollingUpdate"},
    "template": {
      "spec": {
        "containers": [{
          "name": "che-lifecycle-controller",
          "env": [
            {"name": "CHE_REPLICA_ID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
            {"name": "CHE_DATABASE_URL", "valueFrom": {"secretKeyRef": {"name": "che-control-plane-secrets", "key": "database-url"}}},
            {"name": "SCIM_BEARER_TOKEN", "valueFrom": {"secretKeyRef": {"name": "che-control-plane-secrets", "key": "scim-bearer-token"}}},
            {"name": "CHE_AGENT_HEARTBEAT_TOKEN", "valueFrom": {"secretKeyRef": {"name": "che-control-plane-secrets", "key": "agent-heartbeat-token"}}}
          ]
        }]
      }
    }
  }
}'

sudo microk8s kubectl apply -f rendered/templates/enterprise-templates.yaml
sudo microk8s kubectl apply -f rendered/modules/catalog.yaml
```

Deploy `2+` replicas of `che-console` behind `https://che.corp.internal:443` (`--tls-cert` / `--tls-key` from `Secret/che-portal-tls`, `--public-base-url https://che.corp.internal`, `--lifecycle-url http://che-lifecycle-controller.che-extensions.svc:8090`), then seed **10 golden PowerStore `VolumeSnapshot` lineages (`MaxClones: 32` = `320` thin-clone slots)** via `./scripts/snapshot-workspace.sh` and `POST /api/lifecycle/v1/prebuilds` so all 300 developers launch 50M-LOC workspaces in `< 5 seconds`.

---

## 11. Phase 7 — Observability, SIEM Forwarding & Workstation Fleet Rollout

1. **Prometheus, Grafana & SIEM:** Apply `rendered/monitoring/servicemonitor.yaml` and `rendered/monitoring/prometheus-rules.yaml`, import `rendered/monitoring/grafana-dashboard-che-microk8s.json`, and ship `/var/log/che-audit/audit.jsonl` to Splunk / Microsoft Sentinel.
2. **Windows 11 Intune / GPO & macOS / Linux Fleet:**
   - Distribute `che-ssh-auth.exe` (`v2.0.1`), `deploy/windows/vscode-enterprise-policy.json`, and `@cert-authority che.* *.ws.che.corp <SSH_CA_PUBKEY>` (`ssh_known_hosts`).
   - Configure developer SSH access (`deploy/windows/setup-windows-ssh.ps1` or CLI):
     ```powershell
     che-ssh-auth.exe login --ca-url https://ssh-ca.corp.internal:8080 `
       --entra-tenant "<AZURE_ENTRA_TENANT_ID>" --entra-client-id "<CHE_APP_CLIENT_ID>"
     che-ssh-auth.exe config-ssh --wildcard "che.*" `
       --lifecycle-url https://relay.corp.internal:8092 --auto-direct
     ```

---

## 12. 12-Point Site Acceptance Test (SAT) Sign-Off & Disaster Recovery

| # | Gate | Verification Command / Action | Expected Result |
| :--- | :--- | :--- | :--- |
| **1** | **Cluster & Webhook Health** | `./scripts/verify-live-cluster.sh` | All `che-extensions` deployments `Ready`, webhook `caBundle` non-empty. |
| **2** | **TLS 1.3 & Security Headers** | `curl -fsSI https://che.corp.internal/login` | `HTTP/2 200`, TLS 1.3, `HSTS`, `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`. |
| **3** | **Proxy Spoof & CSRF Block** | `curl -H 'X-Forwarded-Email: admin@corp.internal' https://che.corp.internal/auth/me` | Rejected **`HTTP 401`**; cross-site `POST /login` rejected **`HTTP 403`**. |
| **4** | **PostgreSQL HA & Leader Failover** | `curl -b admin.cookie https://che.corp.internal/api/lifecycle/v1/ha/status` | `{"database_mode":"postgres","is_leader":true}`; deleting leader pod fails over lease in `~15s`. |
| **5** | **Entra OIDC (`PKCE`) / SAML SSO** | Sign in via Entra ID / SAML 2.0 | `HttpOnly; Secure; SameSite=Lax` cookie issued; groups synced to `/v1/groups`. |
| **6** | **Thin-Clone `<5s` Start & Unique UID** | Create 50M-LOC workspace; inspect `kubectl -n <user>-<hash8>-che get pvc,pod -o yaml` | `pvc/ws-<name>-pvc` `Bound` on `powerstore-ext4` via `VolumeSnapshot` in `<5s`; unique `runAsUser` (`[100000..599999]`), `32–64 GiB` RAM, `automountServiceAccountToken: false`. |
| **7** | **Per-NS RBAC & CEL Guard** | Attempt Pod create in `kube-system` or `default` as `che-lifecycle-controller` | Blocked **`HTTP 403 Forbidden`** by RBAC + `ValidatingAdmissionPolicy`. |
| **8** | **Direct BGP SSH (`--auto-direct`)** | Click **Open in VS Code** (`ssh che.<ws>`) from Windows 11 campus subnet | Direct L3 connection to `10.220.x.y:2222` in `<300ms`; off-BGP client falls back to `relay.corp.internal:8092`. |
| **9** | **Browser IDE HTTP+WS Isolation** | User B requests `/ide/<userA-ws>/` and `/vscode-remote-resource?path=/projects/x` | Rejected **`HTTP 403 Forbidden`** on both HTTP and WebSocket paths. |
| **10** | **4-Layer Copilot Enterprise Firewall** | Test Copilot Enterprise vs. `curl https://api.openai.com` & `https://github.com` | Copilot Enterprise succeeds; OpenAI, Anthropic, Gemini, and public `github.com` blocked **`HTTP 403`**. |
| **11** | **Stopped PVC Quota Retention** | Stop workspace -> `GET /api/lifecycle/v1/quotas/usage` -> Start workspace | CPU/RAM drop to `0` while `StorageGiB` stays counted and PVC remains `Bound`; Start preserves `/projects` & `~/.vscode-server`. |
| **12** | **SCIM Instant Kill-Switch** | Deactivate user via SCIM (`PATCH /scim/v2/Users/<id> active=false`) | Active browser cookie drops `200 -> 401` and `che-ssh-ca` denies new SSH certs (`403`). |

### Disaster Recovery & Quarterly Rotation
- **Quarterly Cert & SSH CA Rotation:** `KUBECTL="sudo microk8s kubectl" ./scripts/rotate-certs.sh`
- **Backups:** Hourly `etcdctl snapshot save` (`RPO <= 1h`); continuous PostgreSQL 16 WAL archiving (`RPO < 5m`); offline vault backup of `Secret/che-control-plane-secrets`, `.signing.key`, `oidc.enc`, and `saml.enc`; daily Dell PowerStore volume snapshot & remote array replication rules.
