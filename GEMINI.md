# Antigravity Workspace Instructions (`GEMINI.md`)

Baseline: `v1.6.0` (`main`), reviewed `2026-12-12`.

Read [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md) (one-page current-state contract) and [AGENTS.md](AGENTS.md) (canonical architecture map, source owners, and lessons learned) before editing this repository. Update `AGENTS.md` in place rather than duplicating prose here.

## Mandatory Invariants

- **Clean-Room `EPL-2.0` Only:** Every file must carry `SPDX-License-Identifier: EPL-2.0`. Never copy AGPL code from external AGPL repositories.
- **Zero Secret Leakage:** Never write AWS keys, Entra client secrets, SCIM bearer tokens, SSH keys, or `.signing.key` values into Git, logs, or docs.
- **Offline Race Gate:** Run `GOPROXY=off make check` (`go vet`, `26/26` `go test -race`, `scripts/validate-manifests.py`) and `make clean` before committing.
- **Subsystem Skills (`.agents/skills/`):** Activate the matching skill in `.agents/skills/che-*` when modifying Console/Lifecycle endpoints, OIDC/SAML/SCIM/Copilot RBAC, K8s dedicated PVCs/quotas/SSH relay, or the AWS Private VPN MicroK8s lab.
