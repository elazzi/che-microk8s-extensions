<!-- SPDX-License-Identifier: EPL-2.0 -->

# Current-State Contract — Eclipse Che Enterprise Extensions (`v2.0.2`)

**Baseline:** `v2.0.2` (`main`), reviewed `2026-12-12`.  
**License:** 100% clean-room `EPL-2.0` (zero AGPL code copied from external AGPL repositories).  
**Automated Gate:** `GOPROXY=off make check` & `make coverage-gate` — all `37` Go packages (`10` `cmd/*` + `27` `pkg/*`, `>= 85.0%` direct statement coverage, `0` data races, `0` OSV CVEs on `go 1.26.12` + `x/crypto v0.59.0`, including `pkg/netguard`, `pkg/store` PostgreSQL/SSE HA across all 16 control-plane domains, and `pkg/scalebench` 300-concurrent-developer × 50M-LOC scale benchmark), `28` YAML/JSON files (`79` documents) PASS `scripts/validate-manifests.py`, and `terraform/aws-private-vpn-lab/` PASSES `tofu fmt -check && tofu validate` + `8/8` live checks (`scripts/verify-lab.sh`) + `6/6` multi-replica Chrome CDP HA regression (`e2e/cdp_ha_regression.mjs`).

This one-page contract separates capabilities **verified live in code and on Ubuntu 24.04 + MicroK8s (AWS `eu-west-1` Private VPC + Mutual-TLS Client VPN multi-replica HA lab)** from **open physical hardware and corporate owner gates** that require customer infrastructure to complete final site acceptance.

---

## 1. Accepted & Live-Verified Capabilities (`v2.0.2`)

| Domain | Accepted Scope | Verification Basis |
| :--- | :--- | :--- |
| **300-User × 50M-LOC Scale & PostgreSQL 16 HA** | Dual-backend HA datastore (`pkg/store`: `--database-mode postgres` `che_kv_state` JSONB CAS + `che_leader_leases` distributed leader election, or `0600` `--database-mode file`), single-call `/v1/bootstrap`, `/v1/events/stream` SSE push (`EventSource`), deterministic unique kernel UIDs per workspace (`[100000, 599999]`), `4.19M inotify` watches (`99-che-50mloc-sysctl.yaml`), `O_NOFOLLOW` Git/watcher monorepo bootstrap, and `MaxClones: 32` PowerStore `VolumeSnapshot` thin-clone leasing. | `TestScale_300ConcurrentDevelopers_50MLOC_EndToEnd` (`300` concurrent creates in `4.40s`, `6.48 µs` `p99` `O(1)` lookup, `0` races) + live AWS MicroK8s PostgreSQL 16 HA (`database_mode=postgres`, `is_leader=true`, `uid=569418`/`314533`). |
| **Dedicated Storage, Per-Namespace RBAC & Quotas** | Collision-proof `<user>-<hash8>-che` Namespace (`PodSecurity=restricted`), per-namespace `RoleBinding` (`ClusterRole/che-workspace-manager`) + Kubernetes CEL `ValidatingAdmissionPolicy`, `ResourceQuota/user-storage-quota`, dedicated RWO `ws-<name>-pvc` (`projects`/`vscode-server`/`cache` `subPath`s), `automountServiceAccountToken: false`, retained stopped storage (`SuspendCompute`), and per-group + per-user quota overrides. | Unit `-race` suites + live MicroK8s `8/8` `verify-lab.sh` (`ns=admin-corp-internal-8c41b5ca-che`, `ValidatingAdmissionPolicy` active, RWO PVC `Bound`, BOLA/IDOR checks enforced). |
| **Security, Supply-Chain Zero-CVE & Identity** | `0` OSV CVEs (`go 1.26.12`, `x/crypto v0.59.0`; companion `che-operator` `f94e196` & `che-dashboard` `4b8a0c4` patched), mandatory `X-Che-Internal-Token` on loopback `127.0.0.1` control plane, `--trust-forwarded-headers=false` default, `pkg/netguard` DNS-pinning SSRF/IMDS guard, single-pass DOM XSW-safe SAML 2.0 SP + replay cache, Entra ID OIDC (`PKCE S256` + `nonce`), `bcrypt` `users.json` + `/login` rate limit + `jti` `/logout` revocation, CSRF/CSWSH, and CSP/XFO/nosniff/HSTS headers. | OSV.dev batch scan (`1,639` deps), dedicated security regression `-race` suites (`security_regression_test.go`), and live AWS `401` header-spoof, `403` CSRF, `401` loopback `:18090`, and EC2 IMDSv2 `HopLimit=1` verification. |
| **OpenSSH CA, `--auto-direct` & Stateless SSH Relay** | Short-lived (8h) Ed25519 SSH user certs (`che-ssh-ca` with RSA `>= 2048` & `/v1/scim/revoked` check), `che-ssh-auth stdio --auto-direct` (`300ms` Calico BGP `PodIP:2222` fast-path + TLS 1.3 HTTP `101 Upgrade` relay fallback), stateless 3-replica `che-ssh-relay` (`:8092`/`:18092`), and hardened `che-agent` (`StdinPipe`, 15s pre-auth deadline, `force-command`, env allowlist, loopback `direct-tcpip`). | Live workstation `ssh che.local-dev` & `ssh che.ws-dedicated-vol` over OpenVPN -> stateless `che-ssh-relay` (`:18092`), unauthenticated upgrade rejected `HTTP 401`, cross-owner SSH cert rejected. |
| **Dual VS Code, AI Firewall & Reproducible Terraform** | Native VS Code (`Remote - SSH`) + unconditional HTTP+WS owner-checked `/ide/<ws>/` Browser VS Code (`0` loopback fallback); `che-policy-webhook` (`DevWorkspace` + `v1/Pod` + `ephemeralContainers`) + order-10 Calico IMDS-deny `GlobalNetworkPolicy` + DNS-pinned `che-copilot-egress-proxy`; reproducible `terraform/aws-private-vpn-lab/` IaC module. | Chrome CDP (`127.0.0.1:9222`, `0` JS/HTTP errors), OpenTofu `v1.13.11` `fmt -check` + `validate`, and live `8/8` `scripts/verify-lab.sh` PASS. |

---

## 2. Open Hardware & Corporate Owner Gates (Not Claimed Until Site Validation)

Source, 300-user `-race` benchmark, and single-node AWS MicroK8s verification do **not** substitute for physical site qualification on the following customer-owned dependencies:

1. **Physical Dell PowerStore SAN & Multi-Worker Bare-Metal Fleet Qualification:** Manifests (`deploy/storage/powerstore-*.yaml`) and `MaxClones: 32` cross-namespace `VolumeSnapshot` thin-clone logic are verified structurally and under `-race` simulation; live NVMe-TCP / iSCSI multipath attach, array-level thin-clone latency, and external 3-node NVMe `etcd` throughput at 300 concurrent 32–64 GiB pods require physical bare-metal workers and a Dell PowerStore appliance.
2. **Physical Top-of-Rack BGP / Multus VLAN Routing:** `deploy/networking/calico-routable-ippool.yaml`, `multus-vlan-nad.yaml`, `che-pod-sync`, and `che-ssh-auth --auto-direct` are verified in code/manifests; non-NAT corporate L3 `PodIP:2222` routing from Windows subnets requires physical ToR BGP peering or trunked VLAN interfaces.
3. **Production Microsoft Entra ID Tenant & GitHub Enterprise Cloud/EMU Cutover:** Replace lab accounts/test certs with your production Azure Entra App Registration (`Tenant ID`, `Client ID`, `Client Secret`, SAML IdP X.509 cert, SCIM bearer secret) and licensed `*.ghe.com` domain.
4. **Corporate PKI / TLS 1.3 Certificates:** Supply CA-signed certificates via `--tls-cert` / `--tls-key` (or Ingress / `cert-manager` Private CA) so `Secure` session cookies and HSTS run end-to-end over HTTPS.
