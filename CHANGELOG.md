# Changelog

## v0.3.0 (2026-12-10)

Complete Phase 1–4 production release for Ubuntu MicroK8s:

- **Phase 4 FinOps & PowerStore Prebuilds:**
  - Two-stage dormancy reconciler (`pkg/lifecycle/dormancy.go`) with pre-delete Dell PowerStore CSI `VolumeSnapshot` backup and `workspace.dormant` / `workspace.autodelete` audit logging.
  - Dell PowerStore CSI `VolumeSnapshot` warm prebuild pool (`pkg/prebuild/pool.go`), mounted directly into `che-lifecycle-controller` at `GET/POST /v1/prebuilds` and `POST /v1/prebuilds/claim` with atomic claim guarantees and thin-clone PVC generation.
- **Enterprise Operations & Hardening:**
  - Grafana Dashboard JSON (`deploy/monitoring/grafana-dashboard-che-microk8s.json`) + `PrometheusRule` alerts (`deploy/monitoring/prometheus-rules.yaml` and Helm chart parity).
  - Zero-downtime TLS & SSH CA rotation script (`scripts/rotate-certs.sh`), post-deploy live cluster verification (`scripts/verify-live-cluster.sh`), and Day-2 Operations Runbook (`docs/RUNBOOK.md`).
  - Azure sovereign cloud (`ENTRA_AUTH_BASE_URL`) device-code support + live device-code & ConfigMap hot-reload tests.

## v0.2.0 (2026-12-10)

Production operational hardening, Helm chart completion, and observability release:

- **Complete Standalone Helm Chart (`charts/che-microk8s-extensions/`):** All 5 cluster services (`che-policy-webhook`, `che-ssh-ca`, `che-copilot-egress-proxy`, `che-lifecycle-controller`, `che-pod-sync`), Services, RBAC, Mutating/Validating WebhookConfigurations, optional Prometheus `ServiceMonitor`, and post-install `NOTES.txt`.
- **Live Prometheus `/metrics` Instrumentation (`pkg/metrics`):** Zero-dependency Prometheus `0.0.4` exposition wired across all 5 cluster services (`che_policy_admissions_total`, `che_copilot_egress_total`, `che_ssh_ca_sign_requests_total`, `che_lifecycle_workspaces_tracked`, `che_podsync_workspaces_synced`) and verified live in `pkg/e2e`.
- **Cluster Automation & Diagnostics:**
  - Single-file production config renderer (`scripts/render-cluster-config.sh` + `deploy/config.env.example`).
  - CoreDNS workspace zone (`deploy/networking/coredns-workspace-zone.yaml`) and Kyverno automatic Zero-Trust `NetworkPolicy` generator (`deploy/networking/kyverno-workspace-netpol-policy.yaml`).
  - Ubuntu MicroK8s pre-flight doctor (`scripts/microk8s-preflight.sh`) and container/Windows release builder (`scripts/build-push-images.sh`).

## v0.1.0 (2026-12-10)

Initial clean-room EPL-2.0 release of Eclipse Che extensions tailored for **Ubuntu MicroK8s**:

- **Native Routable IPv4 SSH & Dual VS Code (`che-ssh-ca`, `che-agent`, `che-ssh-auth`):**
  - Pure-stdlib Azure Entra ID RS256 JWKS verifier and Ed25519 OpenSSH User Certificate Authority (`8h` TTL).
  - Single-binary `che-agent` embedded RFC 4251–4254 OpenSSH server (`ssh.CertChecker`, `exec`, `shell`, `sftp`, `direct-tcpip`) with backward-compatible `che-code` `/activity/tick`.
  - Cross-compiled `che-ssh-auth.exe` (`windows/amd64`) for Native Microsoft VS Code Remote-SSH on Windows alongside browser `che-code`.
- **Entra ID Group Template RBAC & GitHub Copilot Enterprise-Only AI RBAC (`che-policy-webhook`, `che-copilot-egress-proxy`):**
  - Kubernetes `admission.k8s.io/v1` Validating & Mutating webhook enforcing `rbac.che.eclipse.org/allowed-entra-groups`, typed Devfile parameters, anti-spoofing HMAC stamps, and BYO AI key blocking.
  - L7 HTTP/HTTPS `CONNECT` egress proxy permitting GitHub Copilot Enterprise endpoints only and rejecting third-party AI APIs and personal `github.com` with pod-IP-attributed JSONL audit logs.
- **Server-Side Lifecycle & Pod-IP Synchronization (`che-lifecycle-controller`, `che-pod-sync`, `pkg/audit`):**
  - Activity-aware autostop covering both SSH and browser sessions, hard compliance `MaxDeadline`, cron autostart, and SIEM JSONL audit sink.
  - Dynamic Calico BGP / Multus routable IPv4 discovery patching `DevWorkspace` SSH annotations (`ssh.che.eclipse.org/*`), updating CoreDNS hosts (`che-ws-dns-hosts`), and syncing `che-copilot-egress-proxy` pod identities.
- **Deployment & Automation:**
  - Full Kustomize bundle (`deploy/`), Helm chart (`charts/che-microk8s-extensions/`), single-file cluster config renderer (`scripts/render-cluster-config.sh`), Kyverno automatic Zero-Trust `NetworkPolicy`, Dell PowerStore CSI storage & snapshot helpers, and cross-service `-race` E2E test suite (`pkg/e2e`).
