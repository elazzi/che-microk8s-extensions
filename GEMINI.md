# Antigravity Workspace Instructions (`GEMINI.md`)

Baseline: `v2.0.1` (`main`), reviewed `2026-12-12`.

Read [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md) (one-page current-state contract) and [AGENTS.md](AGENTS.md) (canonical architecture map, 10 binaries / 28 packages, Terraform IaC, and 12 critical engineering lessons learned) before editing this repository. Update `AGENTS.md` in place rather than duplicating prose here.

## Mandatory Invariants

- **Clean-Room `EPL-2.0` & Zero-CVE Baseline:** Every file must carry `SPDX-License-Identifier: EPL-2.0` (`go 1.26.12`, `golang.org/x/crypto v0.59.0+`, `0` OSV CVEs). Never copy AGPL code from external AGPL repositories.
- **Zero Secret Leakage & Loopback Control Plane:** Never write AWS keys, `*.tfstate`, `generated/*`, DB passwords, `CHE_INTERNAL_API_TOKEN`, `POLICY_STAMP_SECRET`, OIDC/SAML secrets, `SCIM_BEARER_TOKEN`, `CHE_SSH_RELAY_TOKEN`, SSH keys, or `.signing.key` into Git, CLI `argv`, logs, or docs. Keep internal control-plane daemons bound to `127.0.0.1` behind `X-Che-Internal-Token`.
- **Offline Race & IaC Gate:** Run `GOPROXY=off make check` (`go vet`, `29/29` `go test -race`, `79` YAML/JSON docs via `scripts/validate-manifests.py`), `tofu fmt -check && tofu validate` (for `terraform/`), and `make clean` before committing.
- **Subsystem Skills (`.agents/skills/`):** Activate the matching skill in `.agents/skills/che-*` when modifying Console/Lifecycle/PostgreSQL HA endpoints, OIDC/SAML/SCIM/SSRF/Copilot RBAC, K8s dedicated PVCs/unique UIDs/thin-clones/SSH relay, or the Terraform AWS Private VPN MicroK8s lab.
