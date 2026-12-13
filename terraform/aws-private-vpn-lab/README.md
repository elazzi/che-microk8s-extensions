<!-- SPDX-License-Identifier: EPL-2.0 -->

# Terraform / OpenTofu Module — AWS Private VPC + Mutual-TLS Client VPN + MicroK8s Lab (`v2.0.2`)

![Terraform AWS Private VPC + Client VPN + MicroK8s Lab Architecture](../../docs/assets/terraform-aws-vpn-lab.svg)

Reproducible Infrastructure-as-Code module provisioning a **zero-public-IP** Ubuntu 24.04 LTS + Canonical MicroK8s (`1.31/stable`) + PostgreSQL 16 HA enterprise lab for **Eclipse Che Enterprise Extensions (`v2.0.2`)** inside an isolated AWS VPC, reachable exclusively over an **AWS Client VPN Mutual-TLS (`UDP 443`)** OpenVPN tunnel (or an optional `/32`-locked SSH bastion).

> For the deep-dive architectural walkthrough, port-isolation matrix, `cloud-init` bootstrap timeline, and troubleshooting guide, see **[docs/TERRAFORM_AWS_LAB.md](../../docs/TERRAFORM_AWS_LAB.md)**.

---

## 1. Prerequisites

Install the following tools on your operator workstation (Linux or macOS; WSL2 supported on Windows):

| Tool | Minimum Version | Purpose | Verification Command |
| :--- | :--- | :--- | :--- |
| **Terraform** *or* **OpenTofu** | `>= 1.6.0` | Infrastructure provisioning (`terraform` and `tofu` are 100% interchangeable) | `terraform version` or `tofu version` |
| **AWS CLI v2** | `>= 2.13` | Authenticated IAM session (`AWS_PROFILE`, `aws sso login`, or `AWS_ACCESS_KEY_ID`) | `aws sts get-caller-identity` |
| **OpenVPN Client** | `>= 2.5` | Connects `tun0` to AWS Client VPN using the generated mutual-TLS `.ovpn` profile | `openvpn --version` |
| **OpenSSH Client** | `>= 8.9` | Host administration (`ED25519`) and `Host che.*` workspace multiplexing (`VS Code Remote-SSH`) | `ssh -V` |
| **`curl`, `jq`, `python3`** | Standard OS | Used by `./scripts/onboard-workstation.sh` and `./scripts/verify-lab.sh` | `jq --version && curl --version` |

Required AWS IAM permissions for the deploying principal: `ec2:*` (VPC, Subnets, IGW, EIP, NAT Gateway, Security Groups, Client VPN, Instances, KeyPairs), `acm:ImportCertificate` / `acm:DeleteCertificate` / `acm:DescribeCertificate` / `acm:ListTagsForCertificate` / `acm:AddTagsToCertificate`, and `logs:*` (Client VPN CloudWatch log group).

---

## 2. What Terraform Provisions Automatically

A single `terraform apply` (or `tofu apply`) stands up the entire hardened `v2.0.2` stack end-to-end with **zero hardcoded secrets** and **zero manual certificate commands**:

1. **Isolated Dual-Subnet AWS VPC (`network.tf`):**
   - Dedicated VPC (`10.50.0.0/16`, DNS hostnames & support enabled).
   - **Public Subnet (`10.50.1.0/24`):** Internet Gateway + Elastic IP + NAT Gateway providing outbound-only package/release/Copilot egress (plus optional `/32`-locked bastion when `enable_bastion = true`).
   - **Private Workload Subnet (`10.50.10.0/24`):** `map_public_ip_on_launch = false` so workload instances never receive a public IPv4 address.
2. **Pure-Terraform Mutual-TLS PKI, ACM Imports & AWS Client VPN (`pki_and_vpn.tf`):**
   - Generates a private Root CA, server certificate (`server.che.internal`, `server_auth`), and client certificate (`client1.che.internal`, `client_auth`) in memory using `hashicorp/tls`, and imports them into AWS Certificate Manager (`aws_acm_certificate`).
   - Provisions an **AWS EC2 Client VPN Endpoint** (`10.60.0.0/22`, `UDP 443`, split-tunnel enabled for `10.50.0.0/16`, 14-day CloudWatch connection audit log group).
   - Writes a ready-to-connect `0600` OpenVPN profile (`generated/<project_name>-<aws_region>.ovpn`) with inline `<ca>`, `<cert>`, and `<key>` blocks, automatically stripping the leading `*.` wildcard from the AWS Client VPN DNS endpoint and injecting `remote-random-hostname` so standard OpenVPN clients resolve AWS's wildcard DNS cleanly out of the box.
   - Generates a dedicated `ED25519` SSH keypair (`aws_key_pair` + `0600 generated/<project_name>-ssh-ed25519.pem`).
3. **Zero-Trust Security Group Firewall (`security_groups.tf`):**
   - `client_vpn` SG restricts VPN client egress into `10.50.0.0/16` strictly to TCP `:22`, `:18080`, `:18088`, and `:18092`.
   - `microk8s_private` SG contains **zero `0.0.0.0/0` inbound rules**—permitting only `:18088` (`che-console`), `:18092` (`che-ssh-relay`), `:18080` (`che-ssh-ca`), and `:22` (`sshd`) from the Client VPN SG (and optional bastion SG). Internal ports (`:18090`, `:18443`, `:13333`, `:13100`, `:13128`, `:15432`, `:16443`) remain closed at the VPC firewall.
4. **IMDSv2 Hop-1 Ubuntu 24.04 Node & Cryptographic Secrets (`compute.tf`):**
   - Canonical Ubuntu 24.04 LTS (`noble`, owner `099720109477`) in `10.50.10.0/24` with `associate_public_ip_address = false`, encrypted `gp3` root EBS (`80 GiB`), and `metadata_options` enforcing **IMDSv2 (`http_tokens = "required"`, `http_put_response_hop_limit = 1`)** so container pods cannot reach EC2 instance metadata (`169.254.169.254`).
   - Six independent `random_password` secrets (`bootstrap_admin_password`, `postgres_password`, `internal_api_token`, `ssh_relay_token`, `scim_bearer_token`, `policy_stamp_secret`) injected via gzipped `user_data_base64` into `0600 /opt/che-microk8s/cfg/secrets.env`.
5. **Automated MicroK8s, PostgreSQL 16 HA & `v2.0.2` Control-Plane Bootstrap (`templates/cloud-init.sh.tftpl`):**
   - Applies Ubuntu security updates and 50M-LOC kernel tuning (`/etc/sysctl.d/99-che-50mloc.conf`: `4,194,304` inotify watches, `1,048,576` `vm.max_map_count`).
   - Installs MicroK8s (`1.31/stable`), enables `dns hostpath-storage ingress rbac`, pins hardened `ingress-nginx` (`v1.15.1`) and `coredns` (`v1.15.0`) images, provisions least-privilege `ServiceAccount/che-lifecycle-sa` in `che-extensions`, and deploys non-root **`postgres:16.16-alpine`** (`10Gi` RWO `che-postgres-pvc`, bound strictly to `127.0.0.1:15432`).
   - Downloads and **SHA256-verifies** `che-microk8s-extensions-v2.0.2-linux-amd64.tar.gz` plus OpenVSCode Server (`1.96.4`), initializes the Ed25519 SSH CA (`/opt/che-microk8s/ca/ca_ed25519`), and starts all 8 systemd units with internal daemons bound strictly to `127.0.0.1` and authenticated via `X-Che-Internal-Token`.

---

## 3. Quickstart (5 Commands)

All commands below work identically with **`terraform`** or **`tofu`** (set `TF=terraform` or `TF=tofu`):

```bash
cd terraform/aws-private-vpn-lab

# 1. Copy example variables and customize region / sizing if desired
cp terraform.tfvars.example terraform.tfvars

# 2. Initialize providers and provision VPC, Mutual-TLS Client VPN & MicroK8s node (~6-8 min)
terraform init
terraform apply

# 3. In a second terminal, connect OpenVPN to the private VPC over UDP 443 Mutual-TLS
sudo openvpn --config "$(terraform output -raw ovpn_config_path)"

# 4. Configure workstation SSH relay token (0600 ~/.ssh/che_relay.env) & Host che.* proxy
#    (Cloud-init finishes MicroK8s + Postgres + v2.0.2 bootstrap ~3-5 min after EC2 launch)
./scripts/onboard-workstation.sh

# 5. Run the automated 8-check live security, HA Postgres, RWO PVC & SSH Relay verifier
./scripts/verify-lab.sh
```

> **Using OpenTofu:** Replace `terraform` with `tofu` (`tofu init`, `tofu apply`, `sudo openvpn --config "$(tofu output -raw ovpn_config_path)"`). Both helper scripts (`onboard-workstation.sh` and `verify-lab.sh`) auto-detect `terraform` or `tofu` automatically.

### Retrieving Console URL & Bootstrap Credentials (Zero Hardcoded Secrets)

No AWS keys, passwords, SSH keys, or OpenVPN profiles are ever committed to Git (`terraform.tfvars`, `*.tfstate*`, and `generated/` are all `.gitignore`d). Authenticate to AWS strictly via your local environment (`export AWS_PROFILE=<your-profile>` or `aws sso login`), then retrieve the randomly generated lab credentials on demand:

```bash
echo "Console URL: $(tofu output -raw console_url)"
echo "Admin User:  $(tofu output -raw bootstrap_admin_email)"
tofu output -raw bootstrap_admin_password ; echo
echo "Dev User:    $(tofu output -raw bootstrap_dev_email)"
tofu output -raw bootstrap_dev_password ; echo
```

### Self-Service Workstation Onboarding (VS Code Remote-SSH + IntelliJ Gateway)

Once OpenVPN (`tun0`) is connected, any developer can configure `~/.ssh/config` (`Host che.*`), install `che-ssh-auth`, and enable zero-egress `"remote.SSH.localServerDownload": "always"` in one command:

```bash
CONSOLE_URL="$(tofu output -raw console_url)"
curl -fsSL "${CONSOLE_URL}/cli/install.sh" | sh
```

### Building & Enabling Isolated `in-pod` Workspaces + Sparse `ext4` Disk Images (`che-nfs-ext4`)

To run workspaces inside isolated non-root Kubernetes pods (`uid=[100000, 599999]`, `PodSecurity=restricted`, OpenJDK 21 + Maven + Python 3 + OpenVSCode Server + `openssh-sftp-server`) backed by fast sparse `ext4` disk images over private NFSv4:

```bash
# 1. Build all 11 binaries from the repository root
GOPROXY=off make build

# 2. Build & import che-workspace:v2.0.2 (Dockerfile.workspace) into MicroK8s containerd on all nodes
docker build -t docker.io/library/che-workspace:v2.0.2 -f Dockerfile.workspace .
docker save docker.io/library/che-workspace:v2.0.2 -o /tmp/che-workspace-v2.0.2.tar
# Copy & import onto each MicroK8s node:
#   sudo microk8s ctr image import /tmp/che-workspace-v2.0.2.tar

# 3. Install che-nfs-ext4-csi on each MicroK8s node & register StorageClass/che-nfs-ext4
#    (serves /var/snap/microk8s/common/var/lib/kubelet/plugins/nfs-ext4.che.eclipse.org/csi.sock)
sudo microk8s kubectl apply -f deploy/extensions/nfs-ext4-csi.yaml

# 4. In the Console UI -> Deployment Settings, set Workspace StorageClass = che-nfs-ext4
#    and set CHE_AGENT_EXECUTION_MODE=in-pod in /opt/che-microk8s/cfg/secrets.env.
```

---

## 4. Reference Tables

### 4.1 Input Variables (`variables.tf`)

| Variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `aws_region` | `string` | `"eu-west-1"` | AWS region for VPC, Client VPN, ACM certificates, and EC2 instances. |
| `project_name` | `string` | `"che-microk8s-lab"` | Prefix applied to AWS resource names, default tags, and `generated/` files. |
| `vpc_cidr` | `string` | `"10.50.0.0/16"` | IPv4 CIDR block for the isolated lab VPC. |
| `public_subnet_cidr` | `string` | `"10.50.1.0/24"` | Public subnet CIDR hosting the NAT Gateway (and optional bastion). |
| `private_subnet_cidr` | `string` | `"10.50.10.0/24"` | Private subnet CIDR (`map_public_ip_on_launch = false`) hosting MicroK8s. |
| `client_vpn_cidr` | `string` | `"10.60.0.0/22"` | Non-overlapping `/22` IPv4 pool leased to Client VPN OpenVPN clients. |
| `enable_split_tunnel` | `bool` | `true` | Route only `vpc_cidr` (`10.50.0.0/16`) across the OpenVPN tunnel. |
| `microk8s_instance_type` | `string` | `"t3.large"` | EC2 instance size for the private Ubuntu 24.04 MicroK8s node. |
| `microk8s_root_volume_gib` | `number` | `80` | Encrypted `gp3` root EBS volume size in GiB (`>= 40` GiB). |
| `enable_bastion` | `bool` | `false` | Deploy an optional SSH jump host in the public subnet. |
| `bastion_instance_type` | `string` | `"t3.micro"` | EC2 instance size for the optional bastion host. |
| `bastion_allowed_cidrs` | `list(string)` | `[]` | Allowed `/32` operator CIDRs for bastion TCP `:22` (`"0.0.0.0/0"` is rejected). |
| `che_release_version` | `string` | `"v2.0.2"` | `elazzi/che-microk8s-extensions` release tag installed and SHA256-verified. |
| `microk8s_channel` | `string` | `"1.31/stable"` | Canonical MicroK8s snap channel installed by `cloud-init`. |
| `openvscode_version` | `string` | `"1.96.4"` | OpenVSCode Server version installed on `127.0.0.1:13100`. |
| `copilot_enterprise_domain` | `string` | `"corp.ghe.com"` | Licensed GitHub Enterprise domain permitted by `che-copilot-egress-proxy`. |
| `bootstrap_admin_email` | `string` | `"admin@corp.internal"` | Initial local bootstrap administrator email in `che-console`. |
| `additional_tags` | `map(string)` | `{}` | Optional extra AWS resource tags merged into provider `default_tags`. |

### 4.2 Module Outputs (`outputs.tf`)

Sensitive outputs are redacted in `terraform apply` logs and can be retrieved individually via `terraform output -raw <output_name>` (or `tofu output -raw <output_name>`).

| Output | Sensitive | Description |
| :--- | :---: | :--- |
| `aws_region` | No | Deployed AWS region. |
| `vpc_id` | No | Isolated AWS VPC ID (`vpc-*`). |
| `private_subnet_id` | No | Private workload subnet ID (`subnet-*`). |
| `microk8s_instance_id` | No | Private Ubuntu 24.04 MicroK8s EC2 instance ID (`i-*`). |
| `microk8s_private_ip` | No | Private VPC IPv4 of the MicroK8s node (`10.50.10.x`). |
| `bastion_public_ip` | No | Public IPv4 of the optional bastion host (`null` when `enable_bastion = false`). |
| `client_vpn_endpoint_id` | No | AWS Client VPN Endpoint ID (`cvpn-endpoint-*`). |
| `ovpn_config_path` | No | Absolute/module path to `0600 generated/<project_name>-<aws_region>.ovpn`. |
| `ssh_private_key_path` | No | Path to `0600 generated/<project_name>-ssh-ed25519.pem`. |
| `console_url` | No | Enterprise Console URL (`http://<microk8s_private_ip>:18088`). |
| `ssh_relay_url` | No | Stateless wildcard SSH Relay URL (`http://<microk8s_private_ip>:18092`). |
| `ssh_ca_url` | No | OpenSSH Ed25519 User CA URL (`http://<microk8s_private_ip>:18080`). |
| `bootstrap_admin_email` | No | Initial bootstrap administrator login email. |
| `bootstrap_admin_password` | **Yes** | Generated bootstrap admin password (`terraform output -raw bootstrap_admin_password`). |
| `ssh_relay_token` | **Yes** | Edge bearer token (`CHE_SSH_RELAY_TOKEN`) authenticating `:18092` SSH relay upgrades. |
| `scim_bearer_token` | **Yes** | Bearer secret (`SCIM_BEARER_TOKEN`) for Entra ID SCIM 2.0 `/scim/v2/*` provisioning. |
| `internal_api_token` | **Yes** | Loopback `X-Che-Internal-Token` authenticating `:18088`/`:18092` to `127.0.0.1:18090`. |

---

## 5. Common Customizations

### 5.1 Scaling Instance Size for Multi-Developer Pilots (5–25 Developers)

Increase vCPU, RAM, and `gp3` storage in `terraform.tfvars`:

```hcl
microk8s_instance_type   = "m6i.2xlarge" # 8 vCPU, 32 GiB RAM
microk8s_root_volume_gib = 250           # 250 GiB encrypted gp3 EBS
```

### 5.2 Enabling the Optional `/32`-Locked SSH Bastion Jump Host

For corporate networks where outbound `UDP 443` OpenVPN is blocked by a strict firewall, enable the hardened bastion restricted to your workstation's `/32` public IP (`0.0.0.0/0` is blocked by Terraform variable validation):

```hcl
enable_bastion        = true
bastion_instance_type = "t3.micro"
bastion_allowed_cidrs = ["203.0.113.42/32"] # Replace with: "$(curl -fsS https://checkip.amazonaws.com)/32"
```

Then SSH or tunnel to the private MicroK8s node without exposing it to the internet:

```bash
KEY="$(terraform output -raw ssh_private_key_path)"
BASTION="$(terraform output -raw bastion_public_ip)"
PRIV_IP="$(terraform output -raw microk8s_private_ip)"

ssh -i "${KEY}" -J "ubuntu@${BASTION}" -L 18088:127.0.0.1:18088 "ubuntu@${PRIV_IP}"
```

### 5.3 Configuring Microsoft Entra ID OIDC (`PKCE S256`), SAML 2.0 & SCIM 2.0

Once connected over OpenVPN:
1. Sign in to `console_url` (`http://<microk8s_private_ip>:18088`) using `bootstrap_admin_email` and `terraform output -raw bootstrap_admin_password`.
2. **Entra ID OIDC:** Navigate to **Settings & Auth -> Microsoft Entra ID OIDC**, enter your Azure `Tenant ID`, `Client ID`, `Client Secret`, and Redirect URI (`http://<microk8s_private_ip>:18088/auth/oidc/callback` or your internal TLS DNS hostname), and click **Save & Test Discovery**. Credentials are encrypted at rest to `oidc.enc` via AES-256-GCM.
3. **SAML 2.0 SSO:** Download SP metadata from `GET /auth/saml/metadata`, upload to Entra ID / Okta / Keycloak, and paste the IdP SSO URL and PEM signing certificate under **Settings & Auth -> SAML 2.0 Single Sign-On** (`saml.enc`).
4. **SCIM 2.0 Provisioning:** Point your IdP SCIM connector at `/scim/v2` using `terraform output -raw scim_bearer_token`. See [docs/RUNBOOK.md](../../docs/RUNBOOK.md) for group mapping and emergency session revocation.

### 5.4 Storing State in an Encrypted Remote S3 Backend

Because Terraform state contains generated PKI keys and `random_password` values, shared team labs should configure an encrypted S3 backend (`backend.tf`):

```hcl
# backend.tf
terraform {
  backend "s3" {
    bucket       = "corp-che-terraform-state"
    key          = "che-microk8s-lab/eu-west-1/terraform.tfstate"
    region       = "eu-west-1"
    encrypt      = true
    kms_key_id   = "alias/terraform-state"
    use_lockfile = true # Native S3 state locking (Terraform >= 1.10 / OpenTofu >= 1.9); or set dynamodb_table = "terraform-locks"
  }
}
```

Run `terraform init -migrate-state` (or `tofu init -migrate-state`) to migrate local state securely.

---

## 6. Estimated AWS Cost Breakdown & Clean Teardown

### 6.1 Approximate On-Demand Cost (`eu-west-1`, USD)

| AWS Resource | Default Configuration | Est. Hourly | Est. Monthly (`730h`) |
| :--- | :--- | ---: | ---: |
| **EC2 Client VPN Endpoint + 1 Subnet Association** | `$0.10/hr` endpoint + `$0.15/hr` association | `~$0.25/hr` | `~$182.50/mo` |
| **VPC NAT Gateway + Elastic IP** | 1 AZ NAT Gateway (`+$0.048/GB` processed) | `~$0.048/hr` | `~$35.04/mo` |
| **MicroK8s Private EC2 (`t3.large`)** | 2 vCPU, 8 GiB RAM, Ubuntu 24.04 LTS | `~$0.0928/hr` | `~$67.74/mo` |
| **Encrypted `gp3` EBS Root Volume** | `80 GiB`, `3000 IOPS`, `125 MB/s` | `~$0.0096/hr` | `~$7.04/mo` |
| **CloudWatch Logs & ACM Private Imports** | 14-day VPN log retention + 2 imported certs | `<$0.002/hr` | `~$1.00/mo` |
| **Optional Bastion (`t3.micro`, off by default)** | Enabled only when `enable_bastion = true` | *(+$0.0116/hr)* | *(+$8.47/mo)* |
| **Total Default Lab (`enable_bastion = false`)** | **Full Zero-Public-IP VPN + MicroK8s Stack** | **`~$0.40/hr`** | **`~$293.32/mo`** |

> **Cost Tip for Ephemeral Testing:** A full 4-hour afternoon sprint or integration test run costs **`~$1.60`** total when torn down afterward with `terraform destroy`.

### 6.2 One-Command Clean Teardown

Disconnect your local OpenVPN client (`Ctrl+C` in the `openvpn` terminal), then destroy all AWS infrastructure, ACM certificates, CloudWatch logs, Elastic IPs, and generated local credentials in one command:

```bash
terraform destroy
# or: tofu destroy
```
