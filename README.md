<!-- SPDX-License-Identifier: EPL-2.0 -->

# Eclipse Che Enterprise Extensions for Ubuntu MicroK8s (`v2.0.2`)

Clean-room, **Eclipse Public License 2.0 (EPL-2.0)** enterprise control plane, developer portal, PostgreSQL HA store, stateless SSH CA/relay, storage provisioner, and security policy suite extending **Eclipse Che** to full **Enterprise CDE** operational parity on **Ubuntu MicroK8s** at **300-developer × 50-million-LOC monorepo scale**—with zero AGPL dependencies:

- **Enterprise Developer & Admin Console (`che-console` `v2.0.2`)** — Fixed-sidebar enterprise portal with single-call `/v1/bootstrap` + `/v1/events/stream` cross-replica SSE live delta push (`EventSource`), multi-replica console state sync, external `che_sa_*` Bearer passthrough, `/share/<id>/` port-share proxy, strict Admin vs. Developer role gating, white-label `/login`, TLS 1.3 support, template/preset wizard, quotas, groups, SAML/OIDC settings, and SIEM audit views.
- **300-User × 50M-LOC Multi-Node Scale & PostgreSQL HA (`pkg/store`, `cmd/che-ssh-relay`)** — Dual-backend HA control-plane store (`--database-mode postgres` with `che_kv_state` optimistic CAS + `che_leader_leases` distributed TTL leader election, or `--database-mode file`), deterministic unique kernel UIDs per workspace (`[100000, 599999]` preventing per-UID Linux `fs.inotify.max_user_watches` exhaustion), in-pod `che-agent` (`:2222`) + per-pod Browser IDE (`:3100`), bounded multi-clone Dell PowerStore `VolumeSnapshot` thin-clone leasing (`MaxClones: 32`), `feature.manyFiles=true` + `core.fsmonitor=true` seeding, `--auto-direct` Calico BGP `PodIP:2222` SSH fast-path, and stateless 3-replica `che-ssh-relay`.
- **Dedicated Per-Workspace `ReadWriteOnce` Storage & Per-User Quotas** — Automatic per-user Kubernetes Namespace (`<user>-che`, `PodSecurity=restricted`), `ResourceQuota` (`user-storage-quota`), dedicated per-workspace RWO `PersistentVolumeClaim` (`ws-<name>-pvc` on **Dell PowerStore CSI** `powerstore-ext4` or `microk8s-hostpath`), isolated non-root `Pod` (`UID 10001`), retained storage quota while `Stopped` (`SuspendCompute`), and per-group + per-user quota overrides.
- **Microsoft Entra ID OIDC (`PKCE S256`), SAML 2.0 SP, SCIM 2.0 & Enterprise Groups** — Full Authorization Code + RFC 7636 PKCE (`S256`) + RS256 JWKS (`oidc.enc`), zero-dependency SAML 2.0 SP (`saml.enc`, XMLDSig RSA-SHA256/SHA1, 5m `InResponseTo` replay guard), bearer-protected `/scim/v2/*` with instant active-session revocation, and idempotent IdP group-to-team sync.
- **Short-Lived OpenSSH Certificates + High-Throughput Wildcard SSH Relay** — Entra ID OIDC JWT -> 8-hour Ed25519 SSH user certificates (`che-ssh-ca`), persistent per-workspace SSH host keys (`che-agent --host-key-file`), direct routable IPv4 SSH (Calico BGP / Multus) **and** token-authenticated wildcard SSH relay (`che.<workspace>` over `/v1/ssh-relay/<ws>` via `che-ssh-auth stdio`, tuned with `TCP_NODELAY` + `64 KiB` `sync.Pool` buffers at `~76 MiB/s`).
- **Dual VS Code Experience with Owner-Gated Browser IDE Proxy** — One-click **Native Windows/Linux VS Code (`Remote - SSH`)** (`vscode://vscode-remote/ssh-remote+che.<ws>/...`) with full official GitHub Copilot Enterprise, plus **Browser VS Code** bound strictly to loopback and served through the authenticated, workspace-owner-checked `/ide/<workspace>/` HTTP + WebSocket proxy.
- **4-Layer GitHub Copilot Enterprise-Only AI RBAC** — Default-deny `che-policy-webhook` (`--require-catalog-template=true`) + BYO AI key rejection + immutable `ai.che.eclipse.org/copilot-access` pod label & HMAC stamp + zero-trust `NetworkPolicy` + `che-copilot-egress-proxy` (`enterprise_domain_only`).
- **Unified Lifecycle, Audit & 10 MCP Tools** — Idle autostop, cron autostart, `VolumeSnapshot` thin-clone prebuilds, port sharing, persistent build & SSH session logs, Prometheus `/metrics`, JSONL SIEM audit sink, and JSON-RPC 2.0 MCP endpoint (`/v1/mcp`).

Read **[docs/ONPREM_ENTERPRISE_ADMIN_GUIDE.md](docs/ONPREM_ENTERPRISE_ADMIN_GUIDE.md)** (and the printable 20-page PDF bundle **[docs/Eclipse-Che-Enterprise-OnPrem-Admin-Manual-v2.0.1.pdf](docs/Eclipse-Che-Enterprise-OnPrem-Admin-Manual-v2.0.1.pdf)**) for the full-scale **300-user × 50M-LOC On-Premises Enterprise Administrator Deployment Manual** (complete with visual architecture, roadmap, Zero-Trust firewall, and SAN storage infographics), **[docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md)** for the complete catalog of deployable components across all 4 supported topologies, **[docs/CURRENT_STATE.md](docs/CURRENT_STATE.md)** for the one-page current-state contract (live-verified scope vs. physical SAN/BGP/Entra site gates), and **[AGENTS.md](AGENTS.md)** for architectural rules and engineering invariants.

![What Can Be Deployed — 5-Layer Enterprise Stack](docs/assets/deployable-stack-v200.svg)

![How to Deploy — 4 Supported Deployment Topologies](docs/assets/deployment-topologies-v200.svg)

---

## Ecosystem Repositories (`elazzi/*`)

| Repository | Role | Status |
| :--- | :--- | :--- |
| **[elazzi/che-microk8s-extensions](https://github.com/elazzi/che-microk8s-extensions)** | 11 clean-room `EPL-2.0` Go binaries (`cmd/*`, `0` OSV CVEs, `>= 85%` `-race` statement coverage), 28 library/scale-benchmark packages (`pkg/*`), Helm chart, Kustomize manifests (incl. `ha-resilience.yaml` PDBs, `nfs-ext4-csi.yaml`, Prometheus/Grafana pack), modular multi-language Dockerfiles, backup/restore script, Terraform AWS VPN Lab, CDP HA regression suite | `v2.0.2` (`main`) |
| **[elazzi/che-dashboard](https://github.com/elazzi/che-dashboard)** | Entra ID group-filtered template catalog API, `CHE_AI_COPILOT_ENTERPRISE_ONLY` guard, Quotas/Insights/Port-Share/Build-Log views, **"Open in Windows VS Code"** deep-link | Merged (`main`) |
| **[elazzi/che-operator](https://github.com/elazzi/che-operator)** | Production `CheCluster` sample profile for Ubuntu MicroK8s + Dell PowerStore CSI + Azure Entra ID (`config/samples/microk8s-enterprise/`) | Merged (`main`) |
| **[elazzi/devworkspace-operator](https://github.com/elazzi/devworkspace-operator)** | Upstream DevWorkspace reconciler (zero code forks required — integrates via `initContainers` and `controller.devfile.io/*` seams) | Upstream-compatible |
| **[elazzi/che](https://github.com/elazzi/che)** | Umbrella architecture & enterprise stack entrypoint (`MICROK8S_ENTERPRISE.md`) | `main` |

---

## Architecture Overview (`v2.0.2`)

```mermaid
flowchart TD
    Dev["Developer Workstation\nNative VS Code Remote-SSH (che-ssh-auth --auto-direct) + Browser"]
    IdP["Microsoft Entra ID / SAML 2.0 IdP\nOIDC PKCE S256 + XSW-Safe SAML ACS + SCIM 2.0"]
    GHE["GitHub Copilot Enterprise\napi.githubcopilot.com / *.ghe.com"]

    subgraph MicroK8s["Ubuntu MicroK8s Cluster (Calico BGP Routable IPv4 / Private Mutual-TLS VPN)"]
        Console["che-console (:18088 / TLS 1.3)\nPortal + OIDC/SAML + CSP/CSRF + Owner-Gated /ide/<ws>/ Proxy"]
        SSHCA["che-ssh-ca (:8080)\nOIDC JWT + SCIM Check -> 8h Ed25519 SSH User Cert"]
        SSHRelay["che-ssh-relay (:8092 / :18092 • 3+ Replicas)\nStateless HTTP 101 Upgrade Wildcard SSH Gateway"]
        LifeCtrl["che-lifecycle-controller (127.0.0.1:8090 + X-Che-Internal-Token)\nWorkspaces, Per-NS RoleBinding, Quotas, Prebuilds, SCIM, Groups, SSE, 10 MCP Tools"]
        PG["PostgreSQL 16 HA Store\nche_kv_state JSONB CAS + che_leader_leases"]
        PolicyWH["che-policy-webhook (:8443)\nDefault-Deny Catalog + Pod/Ephemeral RBAC + BYO AI Block"]
        CopilotProxy["che-copilot-egress-proxy (:3128 • 3x + PDB)\nDNS-Pinned Copilot Enterprise-Only L7 CONNECT Proxy"]
        PodSync["che-pod-sync\nRoutable IPv4 -> DevWorkspace + CoreDNS + Proxy Attribution"]

        subgraph UserNS["Per-User Namespace (<user>-<hash8>-che)\nPodSecurity=restricted + Per-NS RoleBinding + ResourceQuota + IMDS-Deny GlobalNetPol"]
            WSPod["Isolated Non-Root Workspace Pod (Unique UID 100000..599999)\nautomountSAToken=false + che-agent (:2222) + Browser IDE (:3100)"]
            PVC["Dedicated Per-Workspace RWO PVC (ws-<name>-pvc)\npowerstore-ext4 (MaxClones:32 Thin-Clones) / microk8s-hostpath"]
        end
    end

    Dev -->|"HTTPS Portal, SSE & /ide/<ws>/"| Console
    Dev -->|"OIDC -> 8h SSH Cert"| SSHCA
    Dev -->|"Direct BGP PodIP:2222 or TLS 1.3 Relay"| SSHRelay
    SSHRelay -->|"Multiplexed SSH"| WSPod
    Console -->|"X-Che-Internal-Token"| LifeCtrl
    LifeCtrl <-->|"JSONB CAS + Leader Lease"| PG
    Console <-->|"OIDC PKCE / SAML 2.0"| IdP
    IdP -->|"SCIM 2.0 Bearer + Instant Revoke"| LifeCtrl
    LifeCtrl -->|"Ensure NS + RoleBinding + ResourceQuota + RWO PVC + Pod"| UserNS
    WSPod --- PVC
    WSPod -->|"Only if copilot-access=true"| CopilotProxy
    CopilotProxy -->|"Enterprise Allowlist Only"| GHE
```

---

## Repository Layout

```text
.
├── AGENTS.md                      # Canonical agent context, architecture map & 12 lessons learned
├── GEMINI.md                      # Antigravity workspace rule entrypoint
├── CLAUDE.md                      # Claude Code rule entrypoint
├── .agents/
│   ├── rules/                     # Always-on contextual rules (che-enterprise-context.md)
│   └── skills/                    # Progressive-disclosure runbooks (architecture, identity, storage/SSH, AWS lab)
├── cmd/
│   ├── che-agent/                 # In-workspace SSH/SFTP server, 50M-LOC bootstrapper, dotfiles/post-start runner & activity daemon
│   ├── che-console/               # Enterprise portal, OIDC PKCE, XSW-safe SAML 2.0 SP, --auto-tls TLS 1.3, bcrypt/CSRF/CSP & /ide/<ws>/ proxy
│   ├── che-copilot-egress-proxy/  # DNS-pinned GitHub Copilot Enterprise-only L7 CONNECT proxy
│   ├── che-lifecycle-controller/  # PostgreSQL HA control plane (CAS retry), K8s PVC/RBAC/resize/clone, AES env secrets, OOM alerts, quotas, SCIM, SSE, MCP, metrics, audit
│   ├── che-local-oidc/            # Loopback RS256 OIDC test IdP for offline/local sandboxes
│   ├── che-nfs-ext4-csi/          # Zero-dep sparse ext4-on-NFSv4 CSI v1 driver (atomic lock+heartbeat, e2fsck -p, resize2fs, clone)
│   ├── che-pod-sync/              # Live pod IPv4 -> DevWorkspace annotation, CoreDNS & proxy sync
│   ├── che-policy-webhook/        # Default-deny Validating & Mutating Admission Webhook (DevWorkspace + Pod)
│   ├── che-ssh-auth/              # Cross-platform Windows/Linux CLI (OIDC SSH cert, doctor self-check & --auto-direct / TLS 1.3 relay)
│   ├── che-ssh-ca/                # Entra ID OIDC -> 8h Ed25519 OpenSSH User CA (with SCIM revocation check)
│   └── che-ssh-relay/             # Stateless horizontally scalable HTTP 101 Upgrade wildcard SSH gateway (--auto-tls TLS 1.3)
├── pkg/                           # 28 clean-room EPL-2.0 packages (incl. autotls, netguard, store, scalebench, samlsp, workspaces)
├── docker/                        # Modular workspace images (java21, python, golang, node, intellij)
├── charts/che-microk8s-extensions/# Helm chart (v2.0.2)
├── deploy/                        # MicroK8s sysctl, Calico GlobalNetPol, PowerStore/ext4 CSI, Postgres, PDBs, Prometheus/Grafana, Windows GPO
├── terraform/aws-private-vpn-lab/ # Reproducible Terraform/OpenTofu AWS Private VPC + Mutual-TLS Client VPN + MicroK8s lab
├── docs/                          # DEPLOYMENT_GUIDE.md, TERRAFORM_AWS_LAB.md, CURRENT_STATE.md, RUNBOOK.md, assets/*.svg
└── scripts/                       # Image builder, PG backup/restore, turnkey local/MicroK8s/preflight (--scale-300), cert & validator scripts
```

---

## Building & Validating Offline

```bash
# Run Go vet, all 39 race-enabled package test suites (incl. 300-user scalebench), 92 K8s manifest validations & shell lint
GOPROXY=off make check && GOPROXY=off make coverage-gate

# Validate the reproducible Terraform / OpenTofu AWS Private VPN Lab module
(cd terraform/aws-private-vpn-lab && tofu fmt -check && tofu init -backend=false && tofu validate)

# Build all 11 Linux binaries (bin/*) + Windows CLI (bin/che-ssh-auth.exe)
GOPROXY=off make all
```

---

## Dedicated Per-Workspace Storage, 50M-LOC Scale & Quota Model (`v2.0.2`)

1. **Collision-Proof Per-User Namespace (`<user>-<hash8>-che`) & Per-Namespace RBAC:** Deterministically derived from the authenticated UPN with an 8-hex SHA-256 suffix (`PodSecurity=restricted`), bound via a per-namespace `RoleBinding` (`ClusterRole/che-workspace-manager`) enforced by a Kubernetes CEL `ValidatingAdmissionPolicy`.
2. **Per-User Kubernetes `ResourceQuota` (`user-storage-quota`):** Upserted via `PATCH` (`application/merge-patch+json`) to enforce effective `requests.storage`, `persistentvolumeclaims`, `limits.cpu`, and `limits.memory`.
3. **Dedicated RWO PVC (`ws-<name>-pvc`), Unique Kernel UIDs & Thin-Clone Prebuilds:** Provisioned on `powerstore-ext4` (with `MaxClones: 32` cross-namespace `VolumeSnapshot` thin-clones) or `microk8s-hostpath`, mounted with persistent `projects`, `vscode-server`, and `cache` `subPath`s inside non-root `Pod/ws-<name>` (`automountServiceAccountToken: false`) running under a unique kernel UID (`[100000, 599999]`) to prevent per-UID Linux `fs.inotify.max_user_watches` exhaustion across 50M-LOC monorepos.
4. **Stopped vs. Deleted Storage Accounting:**
   - **`Stop` (`POST /v1/ws/<name>/stop`):** Deletes `Pod/ws-<name>` (`?gracePeriodSeconds=0`) and calls `Quotas.SuspendCompute()`, freeing vCPU and RAM immediately while **keeping `ws-<name>-pvc` `Bound` on disk and keeping its `StorageGiB` counted** against the user's storage quota.
   - **`Start` (`POST /v1/ws/<name>/start`):** Re-checks compute quota and spawns a fresh non-root Pod re-attaching the existing `ws-<name>-pvc`.
   - **`Delete` (`DELETE /v1/ws/<name>`):** Deletes both Pod and PVC and calls `Quotas.Release()` to free `StorageGiB`.
5. **Quota Precedence:** Explicit **Per-User Quota Override** (`POST /v1/quotas/users`) > highest matching **Entra/SAML Group Quota** (`POST /v1/quotas`) > conservative `_default` fallback.

---

## Deployment & Operations Guides

- **Full-Scale On-Premises Enterprise Administrator Manual (`300` Users × `50M-LOC`):** [docs/ONPREM_ENTERPRISE_ADMIN_GUIDE.md](docs/ONPREM_ENTERPRISE_ADMIN_GUIDE.md)
- **Full Visual Deployment Guide (All 4 Topologies):** [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md)
- **Reproducible Terraform / OpenTofu AWS Private Client VPN Lab:** [docs/TERRAFORM_AWS_LAB.md](docs/TERRAFORM_AWS_LAB.md) (`terraform/aws-private-vpn-lab/`)
- **Local Zero-K8s Sandbox (`30s`):** `./scripts/deploy-local.sh start`
- **Ubuntu MicroK8s Production / 300-User HA Deployment:** Configure `cluster.env` from `deploy/config.env.example`, run `./scripts/render-cluster-config.sh cluster.env ./rendered`, `./scripts/microk8s-preflight.sh --scale-300`, and deploy via Helm (`charts/che-microk8s-extensions`) or `./scripts/install-microk8s.sh`.
- **Day-2 Runbook & Live Verification Proofs:**
  - [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md)
  - [docs/RUNBOOK.md](docs/RUNBOOK.md)
  - [docs/VERIFICATION_PROOF_REPORT.md](docs/VERIFICATION_PROOF_REPORT.md)

---

## License

Licensed under the [Eclipse Public License 2.0 (EPL-2.0)](LICENSE).
