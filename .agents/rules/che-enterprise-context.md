---
trigger: always_on
---

# Eclipse Che Enterprise Extensions — Always-On Context Rule

Baseline: `v2.0.1` (`main`, `2026-12-12`). Consult `docs/CURRENT_STATE.md` and `AGENTS.md` before making changes, and load the matching `.agents/skills/che-*` skill for detailed procedures.

## Non-Negotiable Rules

1. **Clean-Room `EPL-2.0` & Zero-CVE Dependencies:** Never copy AGPL code from external AGPL repositories; keep `SPDX-License-Identifier: EPL-2.0` headers on all source, manifest, SVG, and Terraform files (`go 1.26.12`, `0` OSV CVEs).
2. **Secrets Hygiene & Loopback Control Plane:** Never commit, pass via CLI `argv`, or log AWS keys, `*.tfstate`, `generated/*`, PostgreSQL URLs, `CHE_INTERNAL_API_TOKEN`, `POLICY_STAMP_SECRET`, OIDC/SAML secrets, `SCIM_BEARER_TOKEN`, `CHE_SSH_RELAY_TOKEN`, SSH private keys, or `.signing.key`. Bind co-located internal control-plane ports (`:8090`/`:18090`, `:8443`/`:18443`, `:13333`, `:13128`, `:13100`, `:15432`) to `127.0.0.1` and enforce `X-Che-Internal-Token`.
3. **300-User × 50M-LOC Scale, Storage & K8s RBAC Invariants:**
   - Assign deterministic unique UIDs per workspace (`WorkspaceUID` `[100000, 599999]`) + `fs.inotify.max_user_watches=4194304` + `O_NOFOLLOW` monorepo seeding + persistent `projects`/`vscode-server`/`cache` PVC `subPath`s.
   - Use collision-proof `<user>-<hash8>-che` namespaces (`PodSecurity=restricted`, `automountServiceAccountToken: false`) and per-namespace `RoleBinding` (`ClusterRole/che-workspace-manager`) + CEL `ValidatingAdmissionPolicy` (`operations: ["CREATE", "UPDATE", "DELETE"]` — never `"PATCH"`!).
   - Bound PowerStore golden snapshot fan-out (`MaxClones: 32`) via cross-namespace `VolumeSnapshotContent` + local `VolumeSnapshot`; use `PATCH` on `ResourceQuota` `409 Conflict`, `?gracePeriodSeconds=0` on Pod stop, and `Quotas.SuspendCompute()` to retain stopped PVC quota.
   - Use `cmd.StdinPipe()` (never `cmd.Stdin = ch`) in `pkg/agent/sshserver.go` and TLS 1.3 in `pkg/sshrelay.DialRelay`.
4. **AppSec, Identity & SSRF Invariants:** Keep `--trust-forwarded-headers=false` by default; enforce `isUserRevoked` everywhere; use `pkg/netguard` DNS-pinning SSRF/IMDS dialers (+ EC2 `HttpTokens=required, HttpPutResponseHopLimit=1` & Calico IMDS deny); verify SAML XMLDSig via single-pass `RawToken()` DOM (never regex + full-doc `xml.Unmarshal`); enforce unconditional HTTP+WS owner checks in `ide_proxy.go` with zero loopback fallback; keep `HttpOnly`-only `bcrypt` sessions (`POST /login` form-urlencoded, CSRF `Sec-Fetch-Site`/`Origin` checks, CSP/XFO/nosniff/HSTS headers).
5. **Verification Gate:** Always pass `GOPROXY=off make check` (`29/29` `-race` packages + `79` manifests), `tofu fmt -check && tofu validate` (when touching `terraform/`), and `make clean` before committing.
