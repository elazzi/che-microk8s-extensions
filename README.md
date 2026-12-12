<!-- SPDX-License-Identifier: EPL-2.0 -->

# Eclipse Che Enterprise Extensions for Ubuntu MicroK8s (`v2.0.1`)

Clean-room, **Eclipse Public License 2.0 (EPL-2.0)** enterprise control plane, developer portal, PostgreSQL HA store, stateless SSH CA/relay, storage provisioner, and security policy suite extending **Eclipse Che** to full **Coder Enterprise** operational parity on **Ubuntu MicroK8s** at **300-developer × 50-million-LOC monorepo scale**—with zero AGPL dependencies:

- **Enterprise Developer & Admin Console (`che-console` `v2.0.0`)** — Fixed-sidebar enterprise portal with single-call `/v1/bootstrap` + `/v1/events/stream` SSE live delta push (`EventSource`), strict Admin vs. Developer role gating, white-label `/login`, TLS 1.3 support, template/preset wizard, quotas, groups, SAML/OIDC settings, and SIEM audit views.
- **300-User × 50M-LOC Multi-Node Scale & PostgreSQL HA (`pkg/store`, `cmd/che-ssh-relay`)** — Dual-backend HA control-plane store (`--database-mode postgres` with `che_kv_state` optimistic CAS + `che_leader_leases` distributed TTL leader election, or `--database-mode file`), deterministic unique kernel UIDs per workspace (`[100000, 599999]` preventing per-UID Linux `fs.inotify.max_user_watches` exhaustion), in-pod `che-agent` (`:2222`) + per-pod Browser IDE (`:3100`), bounded multi-clone Dell PowerStore `VolumeSnapshot` thin-clone leasing (`MaxClones: 32`), `feature.manyFiles=true` + `core.fsmonitor=true` seeding, `--auto-direct` Calico BGP `PodIP:2222` SSH fast-path, and stateless 3-replica `che-ssh-relay`.
- **Dedicated Per-Workspace `ReadWriteOnce` Storage & Per-User Quotas** — Automatic per-user Kubernetes Namespace (`<user>-che`, `PodSecurity=restricted`), `ResourceQuota` (`user-storage-quota`), dedicated per-workspace RWO `PersistentVolumeClaim` (`ws-<name>-pvc` on **Dell PowerStore CSI** `powerstore-ext4` or `microk8s-hostpath`), isolated non-root `Pod` (`UID 10001`), retained storage quota while `Stopped` (`SuspendCompute`), and per-group + per-user quota overrides.
- **Microsoft Entra ID OIDC (`PKCE S256`), SAML 2.0 SP, SCIM 2.0 & Enterprise Groups** — Full Authorization Code + RFC 7636 PKCE (`S256`) + RS256 JWKS (`oidc.enc`), zero-dependency SAML 2.0 SP (`saml.enc`, XMLDSig RSA-SHA256/SHA1, 5m `InResponseTo` replay guard), bearer-protected `/scim/v2/*` with instant active-session revocation, and idempotent IdP group-to-team sync.
- **Short-Lived OpenSSH Certificates + High-Throughput Wildcard SSH Relay** — Entra ID OIDC JWT -> 8-hour Ed25519 SSH user certificates (`che-ssh-ca`), persistent per-workspace SSH host keys (`che-agent --host-key-file`), direct routable IPv4 SSH (Calico BGP / Multus) **and** token-authenticated wildcard SSH relay (`che.<workspace>` over `/v1/ssh-relay/<ws>` via `che-ssh-auth stdio`, tuned with `TCP_NODELAY` + `64 KiB` `sync.Pool` buffers at `~76 MiB/s`).
- **Dual VS Code Experience with Owner-Gated Browser IDE Proxy** — One-click **Native Windows/Linux VS Code (`Remote - SSH`)** (`vscode://vscode-remote/ssh-remote+che.<ws>/...`) with full official GitHub Copilot Enterprise, plus **Browser VS Code** bound strictly to loopback and served through the authenticated, workspace-owner-checked `/ide/<workspace>/` HTTP + WebSocket proxy.
- **4-Layer GitHub Copilot Enterprise-Only AI RBAC** — Default-deny `che-policy-webhook` (`--require-catalog-template=true`) + BYO AI key rejection + immutable `ai.che.eclipse.org/copilot-access` pod label & HMAC stamp + zero-trust `NetworkPolicy` + `che-copilot-egress-proxy` (`enterprise_domain_only`).
- **Unified Lifecycle, Audit & 10 MCP Tools** — Idle autostop, cron autostart, `VolumeSnapshot` thin-clone prebuilds, port sharing, persistent build & SSH session logs, Prometheus `/metrics`, JSONL SIEM audit sink, and JSON-RPC 2.0 MCP endpoint (`/v1/mcp`).

Read **[docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md)** for visual infographics, the complete catalog of deployable components, and step-by-step runbooks across all 4 supported topologies, **[docs/CURRENT_STATE.md](docs/CURRENT_STATE.md)** for the one-page current-state contract (live-verified scope vs. physical SAN/BGP/Entra site gates), and **[AGENTS.md](AGENTS.md)** for architectural rules and engineering invariants.

![What Can Be Deployed — 5-Layer Enterprise Stack](docs/assets/deployable-stack-v200.svg)

![How to Deploy — 4 Supported Deployment Topologies](docs/assets/deployment-topologies-v200.svg)

---

## Ecosystem Repositories (`elazzi/*`)

| Repository | Role | Status |
| :--- | :--- | :--- |
| **[elazzi/che-microk8s-extensions](https://github.com/elazzi/che-microk8s-extensions)** | 10 clean-room `EPL-2.0` Go binaries (`cmd/*`), 27 library/scale-benchmark packages (`pkg/*`), Helm chart, Kustomize manifests, Windows scripts | `v2.0.0` (`main`) |
| **[elazzi/che-dashboard](https://github.com/elazzi/che-dashboard)** | Entra ID group-filtered template catalog API, `CHE_AI_COPILOT_ENTERPRISE_ONLY` guard, Quotas/Insights/Port-Share/Build-Log views, **"Open in Windows VS Code"** deep-link | Merged (`main`) |
| **[elazzi/che-operator](https://github.com/elazzi/che-operator)** | Production `CheCluster` sample profile for Ubuntu MicroK8s + Dell PowerStore CSI + Azure Entra ID (`config/samples/microk8s-enterprise/`) | Merged (`main`) |
| **[elazzi/devworkspace-operator](https://github.com/elazzi/devworkspace-operator)** | Upstream DevWorkspace reconciler (zero code forks required — integrates via `initContainers` and `controller.devfile.io/*` seams) | Upstream-compatible |
| **[elazzi/che](https://github.com/elazzi/che)** | Umbrella architecture & enterprise stack entrypoint (`MICROK8S_ENTERPRISE.md`) | `main` |

---

## Architecture Overview (`v1.6.0`)

```mermaid
flowchart TD
    Dev["Developer Workstation\nNative VS Code Remote-SSH (che-ssh-auth) + Browser"]
    IdP["Microsoft Entra ID / SAML 2.0 IdP\nOIDC PKCE S256 + SAML ACS + SCIM 2.0"]
    GHE["GitHub Copilot Enterprise\napi.githubcopilot.com / *.ghe.com"]

    subgraph MicroK8s["Ubuntu MicroK8s Cluster (Calico BGP Routable IPv4 / Private VPN)"]
        Console["che-console (:18088 / TLS 1.3)\nPortal + OIDC/SAML + Owner-Gated /ide/<ws>/ Proxy"]
        SSHCA["che-ssh-ca (:8080)\nOIDC JWT -> 8h Ed25519 SSH User Cert"]
        LifeCtrl["che-lifecycle-controller (:18090)\nWorkspaces, K8s PVC Provisioner, Quotas,\nWildcard SSH Relay, SCIM, Groups, Audit, 10 MCP Tools"]
        PolicyWH["che-policy-webhook (:8443)\nDefault-Deny Catalog RBAC + Copilot Label + BYO AI Block"]
        CopilotProxy["che-copilot-egress-proxy (:3128)\nCopilot Enterprise-Only L7 CONNECT Proxy"]
        PodSync["che-pod-sync\nRoutable IPv4 -> DevWorkspace + CoreDNS + Proxy Attribution"]

        subgraph UserNS["Per-User Namespace (<user>-che)\nPodSecurity=restricted + ResourceQuota (user-storage-quota) + Zero-Trust NetworkPolicy"]
            WSPod["Isolated Non-Root Workspace Pod (UID 10001)\nche-agent SSH + Loopback Browser IDE (127.0.0.1:13100)"]
            PVC["Dedicated Per-Workspace RWO PVC (ws-<name>-pvc)\npowerstore-ext4 / microk8s-hostpath (Retained on Stop)"]
        end
    end

    Dev -->|"HTTPS Portal & /ide/<ws>/"| Console
    Dev -->|"OIDC -> 8h SSH Cert"| SSHCA
    Dev -->|"Direct IPv4 SSH or Relay (/v1/ssh-relay/<ws>)"| LifeCtrl
    LifeCtrl -->|"Multiplexed SSH / Heartbeats"| WSPod
    Console <-->|"OIDC PKCE / SAML 2.0"| IdP
    IdP -->|"SCIM 2.0 Bearer + Instant Revoke"| LifeCtrl
    LifeCtrl -->|"Ensure NS + ResourceQuota + RWO PVC + Pod"| UserNS
    WSPod --- PVC
    WSPod -->|"Only if copilot-access=true"| CopilotProxy
    CopilotProxy -->|"Enterprise Allowlist Only"| GHE
```

---

## Repository Layout

```text
.
├── AGENTS.md                      # Canonical agent context, architecture invariants & lessons learned
├── GEMINI.md                      # Antigravity workspace rule entrypoint
├── CLAUDE.md                      # Claude Code rule entrypoint
├── .agents/
│   ├── rules/                     # Always-on contextual rules (che-enterprise-context.md)
│   └── skills/                    # Progressive-disclosure runbooks (architecture, identity, storage/SSH, AWS lab)
├── cmd/
│   ├── che-agent/                 # In-workspace static SSH/SFTP server + unified activity tracker
│   ├── che-console/               # Enterprise portal, OIDC PKCE, SAML 2.0 SP, local/SCIM auth & /ide/<ws>/ proxy
│   ├── che-copilot-egress-proxy/  # GitHub Copilot Enterprise-only L7 CONNECT proxy
│   ├── che-lifecycle-controller/  # Workspaces, K8s PVC provisioner, quotas, SSH relay, SCIM, groups, MCP, audit
│   ├── che-local-oidc/            # Local RS256 OIDC test IdP for offline/local deployments
│   ├── che-pod-sync/              # Live pod IPv4 -> DevWorkspace annotation, CoreDNS & proxy sync
│   ├── che-policy-webhook/        # Default-deny Validating & Mutating Admission Webhook
│   ├── che-ssh-auth/              # Cross-platform Windows/Linux CLI (OIDC SSH cert + stdio relay tunnel)
│   └── che-ssh-ca/                # Entra ID OIDC -> 8h Ed25519 OpenSSH User CA
├── pkg/                           # 25 clean-room EPL-2.0 packages (agent, audit, buildlog, copilotproxy, e2e,
│                                  #   enterprise, extauth, groups, insights, lifecycle, mcpserver, metrics,
│                                  #   notify, podsync, policy, portshare, prebuild, quotas, samlsp, scim,
│                                  #   sshca, sshrelay, templates, workspaces)
├── charts/che-microk8s-extensions/# Helm chart (v1.6.0)
├── deploy/                        # MicroK8s OIDC, Calico/Multus/NetPol, PowerStore CSI, CheCluster, Windows GPO
├── docs/                          # CURRENT_STATE.md, RUNBOOK.md, VERIFICATION_PROOF_REPORT.md
└── scripts/                       # Turnkey local/MicroK8s/cert/snapshot scripts & manifest validator
```

---

## Building & Validating Offline

```bash
# Run Go vet, all 26 race-enabled package test suites, and K8s YAML/JSON validation
GOPROXY=off make check

# Build all Linux binaries (bin/*) + Windows CLI (bin/che-ssh-auth.exe)
GOPROXY=off make all
```

---

## Dedicated Per-Workspace Storage & Quota Model (`v1.6.0`)

1. **Per-User Isolated Namespace (`<user>-che`):** Deterministically derived from the authenticated UPN (`ubuntu@corp.internal` -> `ubuntu-corp-internal-che`) and labeled `pod-security.kubernetes.io/enforce=restricted`.
2. **Per-User Kubernetes `ResourceQuota` (`user-storage-quota`):** Automatically upserted via `PATCH` (`application/merge-patch+json`) to enforce the user's effective `requests.storage`, `persistentvolumeclaims`, `limits.cpu`, and `limits.memory`.
3. **Dedicated Per-Workspace `ReadWriteOnce` PVC (`ws-<name>-pvc`):** Provisioned on `--workspace-storage-class` (`powerstore-ext4` in production or `microk8s-hostpath` in single-node labs) and mounted at `/projects` inside non-root `Pod/ws-<name>` (`UID 10001`).
4. **Stopped vs. Deleted Storage Accounting:**
   - **`Stop` (`POST /v1/ws/<name>/stop`):** Deletes `Pod/ws-<name>` (`?gracePeriodSeconds=0`) and calls `Quotas.SuspendCompute()`, freeing vCPU and RAM immediately while **keeping `ws-<name>-pvc` `Bound` on disk and keeping its `StorageGiB` counted** against the user's storage quota.
   - **`Start` (`POST /v1/ws/<name>/start`):** Re-checks compute quota and spawns a fresh non-root Pod re-attaching the existing `ws-<name>-pvc`.
   - **`Delete` (`DELETE /v1/ws/<name>`):** Deletes both Pod and PVC and calls `Quotas.Release()` to free `StorageGiB`.
5. **Quota Precedence:** Explicit **Per-User Quota Override** (`POST /v1/quotas/users`) > highest matching **Entra/SAML Group Quota** (`POST /v1/quotas`) > conservative `_default` fallback.

---

## Deployment & Operations Guides

- **Local Turnkey Stack:** `./scripts/deploy-local.sh up` (spawns local RS256 OIDC, SSH CA, Policy Webhook, Copilot Egress Proxy, Lifecycle Controller, Agent, and Console).
- **Ubuntu MicroK8s Production Deployment:** Configure `cluster.env` from `deploy/config.env.example`, run `./scripts/render-cluster-config.sh cluster.env ./rendered`, then `./scripts/microk8s-preflight.sh && ./scripts/install-microk8s.sh` (or `helm upgrade --install che-ext charts/che-microk8s-extensions`).
- **Windows Developer Wildcard SSH Relay (`~/.ssh/config`):**
  ```sshconfig
  Host che.*
      User dev
      IdentityFile ~/.ssh/che_ed25519
      CertificateFile ~/.ssh/che_ed25519-cert.pub
      ProxyCommand che-ssh-auth.exe stdio --relay-url https://che.corp.example.com --workspace %h
  ```
  Set `CHE_SSH_RELAY_TOKEN` (or pass a `che_sa_*` Service Account token) when `--relay-token` edge enforcement is enabled.
- **Day-2 Runbook & Live Verification Proofs:**
  - [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md)
  - [docs/RUNBOOK.md](docs/RUNBOOK.md)
  - [docs/VERIFICATION_PROOF_REPORT.md](docs/VERIFICATION_PROOF_REPORT.md)

---

## License

Licensed under the [Eclipse Public License 2.0 (EPL-2.0)](LICENSE).
