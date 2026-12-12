# Claude Code Instructions (`CLAUDE.md`)

Baseline: `v2.0.1` (`main`), reviewed `2026-12-12`.

Read [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md) and [AGENTS.md](AGENTS.md) before changing this repository. `AGENTS.md` is the single canonical project map for the 300-user × 50M-LOC architecture, `v2.0.1` security boundaries, Terraform IaC, lessons learned, and verification gates.

## Working Rules

- Recheck `git status -s` and `git log -5 --oneline` before editing.
- Preserve clean-room `EPL-2.0` licensing (`SPDX-License-Identifier: EPL-2.0`) and zero-CVE dependencies (`go 1.26.12`, `golang.org/x/{crypto,sys}`, `go.yaml.in/yaml/v3`, `github.com/lib/pq`).
- Run narrow `GOPROXY=off go test -race <pkg>` first, then `GOPROXY=off make check` (`29/29` packages + `79` manifest docs), `tofu fmt -check && tofu validate` when editing `terraform/`, and `make clean` before committing.
- Consult `.agents/skills/che-*` for step-by-step runbooks on HA architecture, XSW/SSRF-hardened identity & RBAC, dedicated K8s PVCs/unique UIDs/SSH relay, and reproducible Terraform AWS VPN lab operations.
