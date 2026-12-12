# Claude Code Instructions (`CLAUDE.md`)

Baseline: `v1.6.0` (`main`), reviewed `2026-12-12`.

Read [docs/CURRENT_STATE.md](docs/CURRENT_STATE.md) and [AGENTS.md](AGENTS.md) before changing this repository. `AGENTS.md` is the single canonical project map for architecture, packages, security boundaries, lessons learned, and verification gates.

## Working Rules

- Recheck `git status -s` and `git log -5 --oneline` before editing.
- Preserve clean-room `EPL-2.0` licensing (`SPDX-License-Identifier: EPL-2.0`) and minimal stdlib + `golang.org/x/{crypto,sys}` dependencies.
- Run narrow `GOPROXY=off go test -race <pkg>` first, then `GOPROXY=off make check`, and `make clean` before committing.
- Consult `.agents/skills/che-*` for step-by-step runbooks on architecture, identity/RBAC, dedicated K8s PVCs/quotas/SSH relay, and AWS VPN lab operations.
