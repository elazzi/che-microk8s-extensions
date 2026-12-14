<!-- SPDX-License-Identifier: EPL-2.0 -->

# Reproducible AWS Private VPC + Mutual-TLS Client VPN + MicroK8s Lab Guide (`v2.0.1`)

![Terraform AWS Private VPC + Client VPN + MicroK8s Lab Architecture](assets/terraform-aws-vpn-lab.svg)

This guide is the complete operational runbook for deploying **Tier 2 (Private VPN Lab)** of **Eclipse Che Enterprise Extensions (`v2.0.1`)** on AWS using the self-contained Terraform / OpenTofu module in [`terraform/aws-private-vpn-lab/`](../terraform/aws-private-vpn-lab/).

With zero manual PKI scripts and zero hardcoded credentials, the module provisions an isolated AWS VPC, generates a mutual-TLS Certificate Authority and client/server certificates, stands up an **AWS Client VPN (`UDP 443`)** endpoint, and bootstraps a **zero-public-IP Ubuntu 24.04 LTS + MicroK8s (`1.31/stable`) + PostgreSQL 16 HA** node locked behind IMDSv2 hop-limit `1` and loopback control-plane isolation.

---

## 1. Prerequisites

Ensure the following tools are installed on your operator workstation before running the module:

| Requirement | Supported Version | Role in Workflow | Check Command |
| :--- | :--- | :--- | :--- |
| **Terraform** *or* **OpenTofu** | `>= 1.6.0` | Executes `terraform/aws-private-vpn-lab/*.tf` (`terraform` and `tofu` are drop-in compatible) | `terraform version` / `tofu version` |
| **AWS CLI v2 & Credentials** | `>= 2.13` | Authenticates the AWS provider (`AWS_PROFILE`, `aws sso login`, or IAM role credentials) | `aws sts get-caller-identity` |
| **OpenVPN Client** | `>= 2.5` | Establishes the mutual-TLS `UDP 443` `tun` interface into `10.50.0.0/16` | `openvpn --version` |
| **OpenSSH Client** | `>= 8.9` | Connects to host `:22` (`ED25519`) and workspace `Host che.*` via `che-ssh-proxy` | `ssh -V` |
| **`curl`, `jq`, `python3`, `bash`** | Standard POSIX | Executes `scripts/onboard-workstation.sh` and the 8-check `scripts/verify-lab.sh` suite | `jq --version && python3 --version` |

> **Zero Secret Commit Guarantee:** `.gitignore` excludes `.terraform/`, `*.tfstate*`, `*.tfvars` (except `terraform.tfvars.example`), and `terraform/**/generated/` so generated `.ovpn` client certificates, `ED25519` SSH keys, and Terraform state files can never be accidentally committed.

---

## 2. What Terraform Provisions Automatically

### 2.1 Network Topology & Zero-Public-IP Isolation (`network.tf`)

- **Isolated VPC (`10.50.0.0/16`):** Dedicated virtual network with `enable_dns_support = true` and `enable_dns_hostnames = true`.
- **Public Egress Subnet (`10.50.1.0/24`):** Hosts the **Internet Gateway** and **NAT Gateway (Elastic IP)** so the private MicroK8s node can pull Ubuntu security updates, Canonical MicroK8s snaps, SHA256-verified GitHub releases, and licensed GitHub Copilot Enterprise (`*.ghe.com`) traffic without ever accepting inbound internet connections. Optionally hosts a `/32`-locked SSH jump host when `enable_bastion = true`.
- **Private Workload Subnet (`10.50.10.0/24`):** Enforces `map_public_ip_on_launch = false` and routes `0.0.0.0/0` exclusively through the NAT Gateway. The MicroK8s EC2 instance sets `associate_public_ip_address = false` (`PublicIP: None`).

### 2.2 Pure-Terraform Mutual-TLS PKI, AWS ACM & Client VPN (`pki_and_vpn.tf`)

1. **In-Memory X.509 Mutual-TLS PKI:** Uses `tls_private_key`, `tls_self_signed_cert`, `tls_cert_request`, and `tls_locally_signed_cert` to mint a private Root CA, a `server.che.internal` (`server_auth`) certificate, and a `client1.che.internal` (`client_auth`) certificate, importing both into **AWS Certificate Manager (`aws_acm_certificate`)**.
2. **AWS Client VPN Endpoint (`10.60.0.0/22`, `UDP 443`):** Associated with the private subnet, authorized exclusively for `var.vpc_cidr`, configured with split-tunnel routing (`enable_split_tunnel = true`), and wired to a 14-day retention **CloudWatch Log Group** for connection auditing.
3. **Ready-to-Connect `0600` `.ovpn` Profile (Wildcard DNS Fix Included):** AWS Client VPN endpoints publish a wildcard DNS hostname (`*.cvpn-endpoint-<id>.prod.clientvpn.<region>.amazonaws.com`) that standard OpenVPN clients cannot dial directly unless a random subdomain label is prepended. Terraform automatically writes `generated/<project_name>-<aws_region>.ovpn` (`0600`) with:
   - `remote cvpn-endpoint-<id>.prod.clientvpn.<region>.amazonaws.com 443` (via `trimprefix(dns_name, "*.")`)
   - `remote-random-hostname` (instructing OpenVPN to prepend a random hex label matching AWS's `*.` wildcard record)
   - Inline `<ca>`, `<cert>`, and `<key>` PEM blocks—requiring **zero** manual `.ovpn` editing.

### 2.3 Security Group Firewall vs. Loopback Control-Plane Boundary (`security_groups.tf`)

The module enforces defense-in-depth across two independent boundaries—the AWS VPC Security Group edge and Linux `127.0.0.1` loopback binding + `X-Che-Internal-Token` authentication:

| Port | Service / Daemon | Bind Address | AWS Security Group (`microk8s_private`) | Authentication & Access Policy |
| :--- | :--- | :--- | :--- | :--- |
| **`:18088`** | `che-console` | `0.0.0.0:18088` | **OPEN** strictly to Client VPN SG (& optional Bastion SG) | Session cookie (`HttpOnly`, `SameSite=Lax`), CSRF `Sec-Fetch-Site` + Origin guard, CSP/XFO/nosniff headers, owner-checked `/ide/<ws>/` proxy. |
| **`:18092`** | `che-ssh-relay` | `0.0.0.0:18092` | **OPEN** strictly to Client VPN SG (& optional Bastion SG) | Mandatory `Authorization: Bearer <CHE_SSH_RELAY_TOKEN>` (`HTTP 101 Upgrade: che-ssh-relay/v1`), SSRF/IMDS dial block (`169.254.0.0/16`). |
| **`:18080`** | `che-ssh-ca` | `0.0.0.0:18080` | **OPEN** strictly to Client VPN SG (& optional Bastion SG) | RS256 OIDC JWT verification against JWKS before signing 8-hour `ssh-ed25519-cert-v01@openssh.com` user certs. |
| **`:22`** | Host `sshd` | `0.0.0.0:22` | **OPEN** strictly to Client VPN SG (& optional Bastion SG) | Ed25519 public-key authentication only (`generated/<project_name>-ssh-ed25519.pem`). |
| **`:18090`** | `che-lifecycle-controller` | `127.0.0.1:18090` | **CLOSED** (dropped at VPC Security Group) | Requires `X-Che-Internal-Token` (`CHE_INTERNAL_API_TOKEN`) or `SCIM_BEARER_TOKEN` on `/scim/v2/*`. |
| **`:18443`** | `che-policy-webhook` | `127.0.0.1:18443` | **CLOSED** (dropped at VPC Security Group) | TLS Admission Webhook (`--require-catalog-template=true`) + HMAC policy stamp (`POLICY_STAMP_SECRET`). |
| **`:13333`** | `che-agent` HTTP API | `127.0.0.1:13333` | **CLOSED** (dropped at VPC Security Group) | Loopback telemetry & activity heartbeat API (SSH server listens on `:2222` with Ed25519 user-cert auth). |
| **`:13100`** | `openvscode-server` (`1.96.4`) | `127.0.0.1:13100` | **CLOSED** (dropped at VPC Security Group) | Reachable **only** through `che-console` (`:18088/ide/<ws>/`) after workspace ownership verification. |
| **`:13128`** | `che-copilot-egress-proxy` | `127.0.0.1:13128` | **CLOSED** (dropped at VPC Security Group) | L7 `CONNECT` allowlist permitting exclusively GitHub Copilot Enterprise and `var.copilot_enterprise_domain`. |
| **`:15432`** | `postgres:16.16-alpine` | `127.0.0.1:15432` | **CLOSED** (dropped at VPC Security Group) | Non-root MicroK8s Pod backed by `10Gi` RWO `che-postgres-pvc`; password generated via `random_password`. |
| **`:16443`** | MicroK8s `kube-apiserver` | Local node | **CLOSED** (dropped at VPC Security Group) | Scoped `ServiceAccount/che-lifecycle-sa` bearer token + dynamic per-namespace `<user>-<hash>-che` `RoleBinding`. |

### 2.4 IMDSv2 Hop-Limit `1` & Automated `cloud-init` Bootstrap (`compute.tf` & `templates/cloud-init.sh.tftpl`)

1. **Cloud Metadata Hardening:** Both the MicroK8s node and optional bastion enforce `http_tokens = "required"` (IMDSv2 session token mandatory) and `http_put_response_hop_limit = 1` (TTL expires at the EC2 host boundary so workspace containers in MicroK8s cannot obtain IAM credentials from `169.254.169.254`), reinforced by Kubernetes `NetworkPolicy` blocks on `169.254.0.0/16` and `fd00:ec2::254/128`.
2. **Cryptographic Secret Generation:** Six `random_password` resources mint unique per-deployment credentials (`bootstrap_admin_password`, `postgres_password`, `internal_api_token`, `ssh_relay_token`, `scim_bearer_token`, `policy_stamp_secret`) written directly to `0600 /opt/che-microk8s/cfg/secrets.env`.
3. **4-Stage `cloud-init` Execution (~3–5 Minutes After Instance Boot):**
   - **Stage 1 (OS & 50M-LOC Kernel Tuning):** Runs `apt-get update && apt-get -y upgrade`, installs `curl jq git tar ca-certificates python3 openssl`, and applies `/etc/sysctl.d/99-che-50mloc.conf` (`fs.inotify.max_user_watches=4194304`, `fs.inotify.max_user_instances=16384`, `fs.inotify.max_queued_events=262144`, `vm.max_map_count=1048576`).
   - **Stage 2 (MicroK8s & Hardened PostgreSQL 16 PVC):** Installs MicroK8s (`--channel=1.31/stable`), enables `dns hostpath-storage ingress rbac`, upgrades `ingress-nginx` to `registry.k8s.io/ingress-nginx/controller:v1.15.1` and `coredns` to `registry.k8s.io/coredns/coredns:v1.15.0`, creates least-privilege `ServiceAccount/che-lifecycle-sa` in `che-extensions`, and deploys non-root `postgres:16.16-alpine` on `10Gi` RWO PVC `che-postgres-pvc` (`hostIP: 127.0.0.1`, `hostPort: 15432`).
   - **Stage 3 (SHA256-Verified `v2.0.1` Binaries & OpenVSCode `1.96.4`):** Downloads `che-microk8s-extensions-v2.0.1-linux-amd64.tar.gz` and `SHA256SUMS` from GitHub Releases, verifies cryptographic SHA-256 integrity before extracting into `/opt/che-microk8s/bin`, and installs OpenVSCode Server `1.96.4`.
   - **Stage 4 (Ed25519 SSH CA & 8 Hardened `systemd` Services):** Generates `/opt/che-microk8s/ca/ca_ed25519`, writes `0600 /opt/che-microk8s/cfg/secrets.env` (`CHE_DATABASE_MODE=postgres`, `CHE_WORKSPACE_STORAGE_CLASS=microk8s-hostpath`, `CHE_LAB_RESOURCE_CAP=true`), and starts all 8 `v2.0.1` systemd services.

---

## 3. Step-by-Step Quickstart (`terraform` & `tofu`)

Every step below supports **HashiCorp Terraform (`>= 1.6.0`)** and **OpenTofu (`>= 1.6.0`)** interchangeably.

### Step 1 — Configure `terraform.tfvars`

```bash
cd terraform/aws-private-vpn-lab
cp terraform.tfvars.example terraform.tfvars
$EDITOR terraform.tfvars
```

### Step 2 — Initialize & Provision AWS Infrastructure (~6–8 Minutes)

```bash
# With Terraform:
terraform init
terraform apply

# Or with OpenTofu:
# tofu init
# tofu apply
```

*(AWS Client VPN Endpoint creation and subnet association typically take 5–7 minutes; the Ubuntu 24.04 EC2 instance boots in parallel and finishes its `cloud-init` MicroK8s + PostgreSQL 16 bootstrap within ~3–5 minutes.)*

### Step 3 — Connect Your Workstation Over Mutual-TLS OpenVPN

In a dedicated terminal window, start the OpenVPN tunnel using the generated `0600` profile:

```bash
sudo openvpn --config "$(terraform output -raw ovpn_config_path)"
# With OpenTofu:
# sudo openvpn --config "$(tofu output -raw ovpn_config_path)"
```

Wait until OpenVPN prints `Initialization Sequence Completed`. Because `enable_split_tunnel = true` by default, only `10.50.0.0/16` traffic routes through `tun0`.

### Step 4 — Onboard Workstation SSH & Inspect Access Details

Back in your first terminal inside `terraform/aws-private-vpn-lab/`:

```bash
./scripts/onboard-workstation.sh
```

What `onboard-workstation.sh` sets up locally:
- Writes `0600 ~/.ssh/che_relay.env` containing `CHE_SSH_RELAY_TOKEN` read directly from `terraform/tofu output`.
- Installs `~/.local/bin/che-ssh-proxy` (`0755`) wrapping `che-ssh-auth stdio --relay-url <ssh_relay_url> --auto-direct --relay=true`.
- Appends an idempotent `Host che.*` block to `~/.ssh/config` so `ssh che.<workspace>` and **VS Code Desktop (`Remote - SSH`)** connect seamlessly through the stateless `:18092` relay or direct Pod IP.
- Prints your private Console URL and login instructions **without** echoing sensitive tokens/passwords to terminal history (pass `./scripts/onboard-workstation.sh --show-credentials` only if you explicitly want secrets printed).

### Step 5 — Execute the 8-Check Automated Live Verifier

```bash
./scripts/verify-lab.sh
```

`verify-lab.sh` validates the live private stack end-to-end over the VPN tunnel:
1. **Console Health & Hardened Headers (`:18088/healthz`):** Confirms `"version": "v2.0.1"` plus `Content-Security-Policy`, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff`.
2. **Identity Header Spoofing Defense:** Confirms unauthenticated requests forging `X-Forwarded-Email: admin@corp.internal` are rejected with `HTTP 401`.
3. **Cross-Site Request Forgery (CSRF) Defense:** Confirms `POST` mutations carrying `Sec-Fetch-Site: cross-site` are blocked with `HTTP 403`.
4. **Loopback Control-Plane Firewall Check:** Confirms direct VPC TCP connections to `:18090` (`che-lifecycle-controller`) are closed/refused at the Security Group boundary.
5. **Bootstrap Admin Login & Session Issuance:** Authenticates against `POST /login` using `bootstrap_admin_email` and `bootstrap_admin_password`.
6. **PostgreSQL 16 HA Store & Leader Lease (`/api/lifecycle/v1/ha/status`):** Verifies `database_mode == "postgres"` and `is_leader == true`.
7. **Dedicated RWO PVC Workspace Provisioning:** Creates a live workspace via `POST /api/lifecycle/v1/ws`, confirming isolated `<user>-<hash>-che` namespace + dedicated `ReadWriteOnce` `PersistentVolumeClaim` provisioning on `microk8s-hostpath`.
8. **Stateless SSH Relay Edge Health (`:18092`):** Confirms `:18092/healthz` is healthy and unauthenticated relay upgrade attempts fail closed (`HTTP 401`).

---

## 4. Complete Input Variables & Outputs Reference

### 4.1 Input Variables (`terraform/aws-private-vpn-lab/variables.tf`)

| Name | Type | Default | Validation / Notes |
| :--- | :--- | :--- | :--- |
| `aws_region` | `string` | `"eu-west-1"` | Target AWS region (must support EC2 Client VPN & `gp3`). |
| `project_name` | `string` | `"che-microk8s-lab"` | Resource prefix & `Project` tag (`^[a-z0-9-]+$`). |
| `vpc_cidr` | `string` | `"10.50.0.0/16"` | Valid IPv4 CIDR block for the isolated VPC. |
| `public_subnet_cidr` | `string` | `"10.50.1.0/24"` | Public NAT (& optional bastion) subnet inside `vpc_cidr`. |
| `private_subnet_cidr` | `string` | `"10.50.10.0/24"` | Private MicroK8s workload subnet (`PublicIP: None`). |
| `client_vpn_cidr` | `string` | `"10.60.0.0/22"` | AWS Client VPN `/22` (or `/12`–`/22`) client pool, non-overlapping with `vpc_cidr`. |
| `enable_split_tunnel` | `bool` | `true` | Push only `vpc_cidr` routes to VPN clients. |
| `microk8s_instance_type` | `string` | `"t3.large"` | Ubuntu 24.04 MicroK8s EC2 instance type (`2 vCPU / 8 GiB` default). |
| `microk8s_root_volume_gib` | `number` | `80` | Encrypted `gp3` root EBS volume size in GiB. |
| `enable_vpn_cloudwatch_logs` | `bool` | `false` | Optional Client VPN CloudWatch connection logging (requires `logs:CreateLogGroup`). |
| `enable_vpn` | `bool` | `true` | Set `false` to disable all VPN resources and expose gateway ports strictly via `direct_allowed_cidrs`. |
| `direct_allowed_cidrs` | `list(string)` | `[]` | Required when `enable_vpn = false`; permits TCP `22, 18080, 18088, 18092` strictly from these CIDRs (`0.0.0.0/0` rejected). |
| `vpn_allowed_cidrs` | `list(string)` | `[]` | When non-empty (`enable_vpn = true`), replaces AWS Client VPN with a `/32` Security-Group-locked Mutual-TLS OpenVPN gateway; **rejects `"0.0.0.0/0"`**. |
| `vpn_gateway_instance_type` | `string` | `"t3.micro"` | EC2 instance type for the `/32`-locked edge gateway (VPN or direct mode). |
| `enable_bastion` | `bool` | `false` | Provision optional SSH bastion in `public_subnet_cidr`. |
| `bastion_instance_type` | `string` | `"t3.micro"` | EC2 instance type for the optional bastion host. |
| `bastion_allowed_cidrs` | `list(string)` | `[]` | Required when `enable_bastion = true`; **rejects `"0.0.0.0/0"`**. |
| `che_release_version` | `string` | `"v2.0.1"` | Release tag from `elazzi/che-microk8s-extensions` (SHA256-verified). |
| `microk8s_channel` | `string` | `"1.31/stable"` | Canonical MicroK8s snap track installed during `cloud-init`. |
| `openvscode_version` | `string` | `"1.96.4"` | OpenVSCode Server release bound to `127.0.0.1:13100`. |
| `copilot_enterprise_domain` | `string` | `"corp.ghe.com"` | Licensed `*.ghe.com` enterprise host allowed through `:13128`. |
| `bootstrap_admin_email` | `string` | `"admin@corp.internal"` | Initial local admin account seeded into `CHE_CONSOLE_AUTH_USERS`. |
| `additional_tags` | `map(string)` | `{}` | Optional extra AWS resource tags merged into provider `default_tags`. |

### 4.2 Outputs (`terraform/aws-private-vpn-lab/outputs.tf`)

| Name | Sensitive | Example / Retrieval | Purpose |
| :--- | :---: | :--- | :--- |
| `aws_region` | No | `"eu-west-1"` | Active AWS region. |
| `vpc_id` | No | `"vpc-0abc..."` | Isolated VPC identifier. |
| `private_subnet_id` | No | `"subnet-0def..."` | Private MicroK8s subnet identifier. |
| `microk8s_instance_id` | No | `"i-0123..."` | Private Ubuntu 24.04 MicroK8s EC2 instance ID. |
| `microk8s_private_ip` | No | `"10.50.10.24"` | Private IPv4 reachable over OpenVPN `tun`. |
| `bastion_public_ip` | No | `null` or `"52.x.x.x"` | Public IPv4 of optional `/32`-locked bastion. |
| `client_vpn_endpoint_id` | No | `"cvpn-endpoint-..."` | AWS EC2 Client VPN Endpoint identifier. |
| `ovpn_config_path` | No | `"./generated/...ovpn"` | Path to `0600` mutual-TLS OpenVPN profile. |
| `ssh_private_key_path` | No | `"./generated/...pem"` | Path to `0600` Ed25519 SSH private key for `ubuntu@<microk8s_private_ip>`. |
| `console_url` | No | `"http://10.50.10.24:18088"` | Enterprise Admin & Developer Portal URL. |
| `ssh_relay_url` | No | `"http://10.50.10.24:18092"` | Stateless HTTP `101 Upgrade` wildcard SSH Relay URL. |
| `ssh_ca_url` | No | `"http://10.50.10.24:18080"` | OpenSSH Ed25519 User Certificate Authority URL. |
| `bootstrap_admin_email` | No | `"admin@corp.internal"` | Initial administrator email. |
| `bootstrap_admin_password` | **Yes** | `terraform output -raw bootstrap_admin_password` | Generated initial administrator password. |
| `ssh_relay_token` | **Yes** | `terraform output -raw ssh_relay_token` | Bearer secret (`CHE_SSH_RELAY_TOKEN`) for `:18092`. |
| `scim_bearer_token` | **Yes** | `terraform output -raw scim_bearer_token` | Bearer secret (`SCIM_BEARER_TOKEN`) for `/scim/v2/*`. |
| `internal_api_token` | **Yes** | `terraform output -raw internal_api_token` | Loopback `X-Che-Internal-Token` between gateway & `:18090`. |

---

## 5. Customizing Sizing, Bastion Access, Enterprise SSO & Remote State

### 5.1 Instance Sizing Matrix (`microk8s_instance_type`)

`cloud-init` enables `CHE_LAB_RESOURCE_CAP=true` so multiple isolated developer workspace pods fit comfortably on a single lab VM. Choose sizing based on team concurrency:

| Pilot Profile | `microk8s_instance_type` | vCPU / RAM | `microk8s_root_volume_gib` | Concurrent Workspaces |
| :--- | :--- | :--- | :--- | :--- |
| **Individual / CI Smoke Lab (Default)** | `t3.large` | `2 vCPU` / `8 GiB` | `80 GiB` | `1–3` workspaces |
| **Small Engineering Team Pilot** | `m6i.xlarge` / `t3.xlarge` | `4 vCPU` / `16 GiB` | `150 GiB` | `4–8` workspaces |
| **Full Tier 2 VPN Pilot (`5–25` Devs)** | `m6i.2xlarge` | `8 vCPU` / `32 GiB` | `300 GiB` | `10–20` workspaces |

### 5.2 Optional `/32`-Locked Bastion Host (`enable_bastion = true`)

By default, `enable_bastion = false` so the VPC exposes **zero** public EC2 listeners. If you need SSH `ProxyJump` access from a network that blocks outbound `UDP 443`, enable the bastion with your exact `/32` public IPv4:

```hcl
enable_bastion        = true
bastion_instance_type = "t3.micro"
bastion_allowed_cidrs = ["198.51.100.17/32"] # Never 0.0.0.0/0 (rejected by validation)
```

Inspect `cloud-init` progress or systemd units on the private node via `ProxyJump` (or directly over OpenVPN without a bastion):

```bash
# Directly over OpenVPN:
ssh -i "$(terraform output -raw ssh_private_key_path)" \
  "ubuntu@$(terraform output -raw microk8s_private_ip)" \
  'cloud-init status --wait && systemctl is-active che-console che-lifecycle che-ssh-relay che-ssh-ca che-policy-webhook che-copilot-proxy che-agent'
```

### 5.3 Microsoft Entra ID OIDC (`PKCE S256`), SAML 2.0 & SCIM 2.0 Cutover

The lab boots with a local bootstrap administrator (`bootstrap_admin_email`) so you can configure corporate SSO live through `che-console` without embedding Azure client secrets in Terraform variables or EC2 user-data:

1. **Microsoft Entra ID OIDC:** Register `http://<microk8s_private_ip>:18088/auth/oidc/callback` (or your internal TLS Ingress hostname) as a Web Redirect URI in Entra ID. In **`che-console` -> Settings & Auth -> Microsoft Entra ID OIDC**, enter `Tenant ID`, `Client ID`, `Client Secret`, and Redirect URI, then click **Save & Test Discovery**. `che-console` encrypts the config to `oidc.enc` (`AES-256-GCM` keyed by `0600 .signing.key`) and enforces RFC 7636 `PKCE S256` + RS256 JWKS verification.
2. **Zero-Dependency SAML 2.0 SP:** Fetch SP metadata XML from `http://<microk8s_private_ip>:18088/auth/saml/metadata`, configure your IdP (Entra Enterprise App SAML, Okta, Keycloak, ADFS), and upload the IdP SSO Redirect URL and PEM X.509 signing certificate in **Settings & Auth -> SAML 2.0 Single Sign-On** (`saml.enc`).
3. **SCIM 2.0 & Instant Session Revocation:** Configure Entra SCIM provisioning against `/scim/v2` using `terraform output -raw scim_bearer_token`. Deactivating a user in Entra immediately revokes active `che-console` browser sessions (`HTTP 200 -> 401`). See [RUNBOOK.md](RUNBOOK.md) for Day-2 template RBAC and Copilot group policies.

### 5.4 Encrypted Remote S3 State Backend

For persistent team pilots, store Terraform state in an SSE-KMS encrypted S3 bucket (`terraform/aws-private-vpn-lab/backend.tf`) rather than local `terraform.tfstate`:

```hcl
terraform {
  backend "s3" {
    bucket       = "corp-infosec-tfstate"
    key          = "che-microk8s-extensions/aws-private-vpn-lab/terraform.tfstate"
    region       = "eu-west-1"
    encrypt      = true
    kms_key_id   = "alias/che-tfstate-kms"
    use_lockfile = true # Or dynamodb_table = "che-tfstate-locks" on Terraform < 1.10
  }
}
```

---

## 6. Estimated AWS Cost Breakdown & One-Command Clean Teardown

### 6.1 Hourly & Monthly Cost Breakdown (`eu-west-1` On-Demand, USD)

| Component | Default Resource Spec | Hourly Rate | 30-Day (`730h`) | Notes |
| :--- | :--- | ---: | ---: | :--- |
| **AWS Client VPN Endpoint** | 1 Endpoint + 1 Private Subnet Association | `$0.2500/hr` | `$182.50` | `$0.10/hr` endpoint + `$0.15/hr` association (`$0.05/hr` per active client connection) |
| **VPC NAT Gateway + EIP** | 1 Public Subnet NAT Gateway | `$0.0480/hr` | `$35.04` | Plus `$0.048/GB` data processed during initial bootstrap/downloads |
| **MicroK8s EC2 (`t3.large`)** | 2 vCPU, 8 GiB RAM (`PublicIP: None`) | `$0.0928/hr` | `$67.74` | Scales linearly if upgraded to `m6i.xlarge` (`~$0.214/hr`) or `m6i.2xlarge` (`~$0.428/hr`) |
| **Encrypted `gp3` EBS (`80 GiB`)** | `3000 IOPS`, `125 MB/s`, AWS KMS | `$0.0096/hr` | `$7.04` | `$0.088/GiB-month` in `eu-west-1` |
| **CloudWatch Logs & ACM** | 14-day VPN logs + 2 imported certs | `~$0.0014/hr` | `~$1.00` | Imported ACM certificates incur `$0.00` monthly fee |
| **Optional Bastion (`t3.micro`)** | Disabled (`enable_bastion = false`) | *(`$0.0116/hr`)* | *(`$8.47`)* | Only billed when `enable_bastion = true` |
| **Total Default Run-Rate** | **Complete Private VPN + MicroK8s Lab** | **`~$0.40/hr`** | **`~$293.32`** | **`~$3.20` per 8-hour workday** when created on demand and destroyed after testing |

### 6.2 One-Command Clean Teardown

1. Stop your workstation OpenVPN process (`Ctrl+C` in the `sudo openvpn` terminal).
2. Run `terraform destroy` (or `tofu destroy`) from `terraform/aws-private-vpn-lab/`:

```bash
cd terraform/aws-private-vpn-lab
terraform destroy
# or: tofu destroy
```

Terraform disassociates and deletes the Client VPN endpoint, releases the NAT Gateway Elastic IP, terminates the MicroK8s (and optional bastion) EC2 instances and encrypted `gp3` EBS volumes, deletes the imported ACM server/client certificates and CloudWatch log group, and removes the local `0600` files under `generated/`.

---

## 7. Troubleshooting Quick Reference

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| `verify-lab.sh` reports connection timeout to `10.50.10.x:18088` right after `terraform apply` | Either OpenVPN `tun0` is not connected yet, or `cloud-init` is still finishing its ~3–5 minute MicroK8s + PostgreSQL bootstrap | Verify `ip addr show tun0` (or `ifconfig utun`) shows a `10.60.x.x` IP, then SSH to `ubuntu@$(terraform output -raw microk8s_private_ip)` with `ssh_private_key_path` and run `cloud-init status --wait` or `sudo tail -f /var/log/cloud-init-output.log`. |
| `ssh che.<workspace>` fails with `HTTP 401` from `:18092` | Workstation `~/.ssh/che_relay.env` is stale after a `terraform destroy` + re-`apply` (which rotates `random_password.ssh_relay_token`) | Re-run `./scripts/onboard-workstation.sh` to sync the newly generated `CHE_SSH_RELAY_TOKEN` into `0600 ~/.ssh/che_relay.env`. |
| `terraform plan` rejects `bastion_allowed_cidrs` | `enable_bastion = true` was set with `bastion_allowed_cidrs = []` or `["0.0.0.0/0"]` | Pass your explicit operator `/32` public IPv4 (e.g., `["203.0.113.42/32"]`). |
