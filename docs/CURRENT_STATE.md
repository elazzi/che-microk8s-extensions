<!-- SPDX-License-Identifier: EPL-2.0 -->

# Current-State Contract — Eclipse Che Enterprise Extensions (`v2.0.1`)

**Baseline:** `v2.0.1` (`main`), reviewed `2026-12-12`.  
**License:** 100% clean-room `EPL-2.0` (zero AGPL code copied from external AGPL repositories).  
**Automated Gate:** `GOPROXY=off make check` — `29/29` Go packages PASS under `-race` (`0` OSV CVEs on `go 1.26.12` + `x/crypto v0.59.0`, including `pkg/netguard`, `pkg/store` PostgreSQL/SSE HA, and `pkg/scalebench` 300-concurrent-developer × 50M-LOC scale benchmark), `28` YAML/JSON files (`79` documents) PASS `scripts/validate-manifests.py`.

This one-page contract separates capabilities **verified live in code and on Ubuntu 24.04 + MicroK8s `v1.31.14` (AWS `eu-west-1` Private VPC + Client VPN lab)** from **open physical hardware and corporate owner gates** that require customer infrastructure to complete final site acceptance.

---

## 1. Accepted & Live-Verified Capabilities (`v1.6.0`)

| Domain | Accepted Scope | Verification Basis |
| :--- | :--- | :--- |
| **Dedicated Per-Workspace Storage & Quotas** | Automatic per-user namespace (`<user>-che`, `PodSecurity=restricted`), Kubernetes `ResourceQuota` (`user-storage-quota`), dedicated per-workspace `ReadWriteOnce` `PersistentVolumeClaim` (`ws-<name>-pvc`), non-root `Pod` (`UID 10001`), retained `StorageGiB` while `Stopped` (`Quotas.SuspendCompute`), and per-group + per-user quota overrides (`/v1/quotas/users`, `/v1/quotas/usage`). | Unit `-race` tests + live MicroK8s `1.31.14` `Bound` `50Gi` PVC, stopped-workspace `HTTP 403` over-quota rejection, and `Stop -> Start` file persistence proof. |
| **Enterprise Identity (OIDC + SAML 2.0 + SCIM 2.0 + Groups)** | Microsoft Entra ID OIDC Authorization Code + RFC 7636 PKCE (`S256`) + RS256 JWKS (`oidc.enc`), zero-dependency SAML 2.0 SP (`saml.enc`, SP metadata XML, HTTP-Redirect `AuthnRequest`, RSA-SHA256/SHA1 XMLDSig ACS, 5m `InResponseTo` replay guard), bearer-authenticated SCIM 2.0 (`/scim/v2/*`) with instant active-session revocation (`/v1/scim/revoked`), and persistent Enterprise Groups & Teams (`/v1/groups`). | Unit `-race` suites (`cmd/che-console`, `pkg/samlsp`, `pkg/scim`, `pkg/groups`, `pkg/sshca`) + live AWS session revocation & SSO metadata/redirect tests. |
| **Native SSH CA + Token-Gated Wildcard SSH Relay** | Short-lived (8h) Ed25519 OpenSSH user certificates (`che-ssh-ca`), persistent per-workspace SSH host keys (`che-agent --host-key-file`), and multiplexed HTTP `Upgrade: che-ssh-relay/v1` wildcard relay (`che.<workspace>` via `che-ssh-auth stdio`) with `TCP_NODELAY`, `64 KiB` `sync.Pool` buffers, and `--relay-token` / `che_sa_*` edge bearer auth. | `76.0 MiB/s` sustained throughput / `81 ms` RTT measured live over AWS bastion tunnel; unauthenticated relay upgrade rejected `HTTP 401`. |
| **Dual VS Code + Owner-Gated Browser IDE Proxy** | Primary Native Windows/Linux VS Code (`Remote - SSH` via `vscode://` deep-link) + secondary Browser VS Code bound to loopback (`127.0.0.1:13100`) behind authenticated, workspace-owner-checked HTTP + WebSocket reverse proxy `/ide/<workspace>/`. | Direct VPC `:13100` closed; cross-user `GET /ide/<ws>/` rejected `HTTP 403`; owner `HTTP 200` + live Python execution verified via Chrome CDP. |
| **Zero-Trust Pod Security, Template RBAC & Copilot Firewall** | Default-deny `che-policy-webhook` (`--require-catalog-template=true`), Entra group template ACLs, BYO AI API key rejection, immutable `ai.che.eclipse.org/copilot-access` pod labels + HMAC stamp, `PodSecurity=restricted` namespaces, `NetworkPolicy` lateral/egress lockdown, and `che-copilot-egress-proxy` (`enterprise_domain_only`). | Privileged escape pod blocked by MicroK8s API; unlabeled `DevWorkspace` denied `403`; `CONNECT` to OpenAI/Anthropic/Gemini/`github.com` blocked `403`. |
| **Enterprise Console UI, Audit & MCP** | Enterprise Console (`che-console`, 240px sidebar + 56px top bar, TLS 1.3 support), persistent `audit.jsonl`, `buildlogs.json`, `enterprise.json`, `templates.json`, `quotas.json`, `groups.json`, Prometheus `/metrics`, and 10 JSON-RPC 2.0 MCP tools (`/v1/mcp`). | Chrome DevTools (`127.0.0.1:9222`) visual & DOM audit (`0` console errors, `0px` horizontal overflow) + systemd restart persistence proof. |

---

## 2. Open Hardware & Corporate Owner Gates (Not Claimed Until Site Validation)

Source and single-node AWS MicroK8s verification (`96.3 / 100`) do **not** substitute for physical site qualification on the following customer-owned dependencies:

1. **Physical Dell PowerStore SAN Qualification:** Manifests (`deploy/storage/powerstore-*.yaml`) and `--workspace-storage-class powerstore-ext4` + `VolumeSnapshot` prebuild claims are validated structurally and against `microk8s-hostpath`; live NVMe-TCP / iSCSI multipath attach, online volume expansion, and array-level thin-clone latency require a physical Dell PowerStore appliance.
2. **Physical Top-of-Rack BGP / Multus VLAN Routing:** `deploy/networking/calico-routable-ippool.yaml`, `multus-vlan-nad.yaml`, and `che-pod-sync` IPv4 discovery are validated in code/manifests; real non-NAT L3 pod reachability from corporate Windows subnets requires physical ToR BGP peering or trunked VLAN interfaces.
3. **Production Microsoft Entra ID Tenant & GitHub Enterprise Cloud/EMU Cutover:** Replace lab local/test certificates with real Azure Entra App Registration (`Tenant ID`, `Client ID`, `Client Secret`, SAML IdP signing cert, SCIM bearer secret in Entra Enterprise App provisioning) and your licensed `*.ghe.com` domain.
4. **Corporate PKI / TLS 1.3 Certificates:** Supply CA-signed certificates via `--tls-cert` / `--tls-key` (or MicroK8s Ingress / cert-manager Private CA `ClusterIssuer`) so `Secure` session cookies and HTTPS-only HSTS run end-to-end.
5. **Multi-Node Control-Plane HA (Optional Scale Gate):** State files (`users.json`, `oidc.enc`, `saml.enc`, `quotas.json`, `workspaces.json`, `buildlogs.json`) use atomic local RWO persistence (`0600`/`0640`); active-active multi-replica `che-lifecycle-controller` failover would require migrating JSON state to PostgreSQL or Kubernetes CRDs/leases.
