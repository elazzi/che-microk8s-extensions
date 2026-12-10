# Changelog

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
