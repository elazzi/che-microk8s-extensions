---
name: che-aws-vpn-lab-and-verification
description: >-
  Provisions via Terraform/OpenTofu (terraform/aws-private-vpn-lab/), operates,
  upgrades in-place, and verifies the private AWS VPC + Mutual-TLS Client VPN +
  Ubuntu MicroK8s + PostgreSQL 16 HA lab deployment (v2.0.1), including OpenVPN
  remote-random-hostname tuning, loopback control-plane security, 8-check verify-lab.sh,
  and Chrome DevTools (:9222) UI verification. Use when deploying to AWS, upgrading
  the live MicroK8s lab, running readiness/security audits, or tearing down AWS resources.
---
<!-- SPDX-License-Identifier: EPL-2.0 -->

# Che AWS Private VPN + MicroK8s Lab & Live Verification (`v2.0.1`)

Use this skill when provisioning from scratch via `terraform/aws-private-vpn-lab/`, connecting to, upgrading in-place, auditing, or tearing down the private AWS `eu-west-1` MicroK8s lab.

## 1. Non-Negotiable Cloud & Credential Rules

- **Zero Secret Leakage:** Never write AWS keys, `*.tfstate`, `terraform/**/generated/*`, PostgreSQL passwords, `CHE_INTERNAL_API_TOKEN`, `POLICY_STAMP_SECRET`, or `.signing.key` / `secrets.env` contents to Git, CLI `argv`, logs, or Markdown docs.
- **Zero Public IP & IMDSv2 `HopLimit=1`:** MicroK8s EC2 instances must run in the private subnet (`10.50.10.0/24`, `PUBLIC_IP=None`) with **IMDSv2 `HttpTokens=required` AND `HttpPutResponseHopLimit=1`** (default hop-limit `2` allows routed Kubernetes pods to reach `169.254.169.254`!).
- **Strict Security Group & Loopback Split:**
  - Expose **only** TCP `18088` (`che-console`), `18092` (`che-ssh-relay`), `18080` (`che-ssh-ca`), and `22` (`sshd`) to the Client VPN Security Group / CIDR (`0.0.0.0/0` inbound is forbidden).
  - Bind internal daemons (`che-lifecycle :18090`, `che-policy-webhook :18443`, `che-agent` HTTP `:13333`, `che-copilot-proxy :13128`, `che-vscode-web :13100`, `che-postgres :15432`) strictly to **`127.0.0.1`** with `CHE_INTERNAL_API_TOKEN` enforced.
- Always confirm with the user before running `terraform destroy` / tearing down an active AWS lab if they asked to keep it running.

## 2. Reproducible Terraform / OpenTofu Lab Workflow (`terraform/aws-private-vpn-lab/`)

Documented in `docs/TERRAFORM_AWS_LAB.md` and compatible with both `terraform` (`>= 1.6.0`) and `tofu` (`>= 1.6.0`):

1. **Validate Offline (Zero AWS Calls):**
   ```bash
   cd terraform/aws-private-vpn-lab
   tofu fmt -check && tofu init -backend=false && tofu validate
   bash -n scripts/onboard-workstation.sh scripts/verify-lab.sh
   ```
2. **Provision VPC, Pure-Terraform Mutual-TLS Client VPN & `v2.0.1` MicroK8s + PostgreSQL 16 HA:**
   ```bash
   cd terraform/aws-private-vpn-lab
   cp terraform.tfvars.example terraform.tfvars
   terraform init && terraform apply   # or: tofu init && tofu apply
   ```
   - **Critical `.ovpn` Lesson:** AWS Client VPN `dns_name` begins with `*.cvpn-endpoint-...`. `pki_and_vpn.tf` uses `trimprefix(dns_name, "*.")` alongside `remote-random-hostname` so OpenVPN 2.7 prepends random hex labels cleanly (`<hex>.cvpn-endpoint-...`) instead of failing DNS resolution on `<hex>.*.cvpn-endpoint-...`.
   - **Critical `.tftpl` Lesson:** Escape all bash `${VAR}` expansions as `$${VAR}` inside `templates/cloud-init.sh.tftpl` so Terraform only interpolates its 11 declared template keys.
3. **Connect Mutual-TLS OpenVPN, Onboard Workstation & Run 8-Check Live Verifier:**
   ```bash
   sudo openvpn --config "$(terraform output -raw ovpn_config_path)" --daemon
   ./scripts/onboard-workstation.sh    # Writes 0600 ~/.ssh/che_relay.env, ~/.local/bin/che-ssh-proxy (:18092) & Host che.*
   ./scripts/verify-lab.sh             # Verifies 8/8 security, PostgreSQL HA, RWO PVC, and stateless SSH relay gates
   ```

## 3. In-Place `vX.Y.Z` Upgrade on Live MicroK8s Node

1. Upload `dist/che-microk8s-extensions-vX.Y.Z-linux-amd64.tar.gz` over OpenVPN (`tun`) or `/32` bastion `ProxyCommand` to `ubuntu@${PRIVATE_IP}:/tmp/`.
   - **SSH Heredoc Rule:** Omit `-n` when feeding `ssh ... 'bash -s' <<'REMOTE'` (since `-n` redirects stdin from `/dev/null`!), and pass `-n` on single-line non-stdin `ssh` commands.
2. Apply updated RBAC & CEL admission manifests (`sudo microk8s kubectl apply -f deploy/extensions/namespace-and-rbac.yaml`).
   - Keep `che-extensions` at `pod-security.kubernetes.io/warn: restricted` when `che-postgres` uses `hostPort: 15432`, while `<user>-<hash8>-che` workspace namespaces enforce `pod-security.kubernetes.io/enforce: restricted`.
   - Ensure MicroK8s addons stay patched (`coredns:v1.15.0`, `ingress-nginx/controller:v1.15.1`).
3. Ensure `0600` `/opt/che-microk8s/cfg/secrets.env` defines `CHE_DATABASE_MODE=postgres`, `CHE_DATABASE_URL`, `CHE_INTERNAL_API_TOKEN`, `POLICY_STAMP_SECRET`, `CHE_SSH_RELAY_TOKEN`, `SCIM_BEARER_TOKEN`, `CHE_LAB_RESOURCE_CAP=true`, `KUBE_API_URL=https://127.0.0.1:16443`, `KUBE_BEARER_TOKEN`, and `KUBE_INSECURE_SKIP_TLS_VERIFY=true`.
4. Install all 9 binaries (`che-agent`, `che-console`, `che-copilot-egress-proxy`, `che-lifecycle-controller`, `che-pod-sync`, `che-policy-webhook`, `che-ssh-auth`, `che-ssh-ca`, `che-ssh-relay`) into `/opt/che-microk8s/bin/`, restart systemd units, and run `./terraform/aws-private-vpn-lab/scripts/verify-lab.sh` (`8/8` checks PASS) + Chrome CDP (`127.0.0.1:9222`) visual verification.
