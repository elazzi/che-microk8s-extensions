---
trigger: always_on
---

# Eclipse Che Enterprise Extensions — Always-On Context Rule

Baseline: `v1.6.0` (`main`, `2026-12-12`). Consult `docs/CURRENT_STATE.md` and `AGENTS.md` before making changes, and load the matching `.agents/skills/che-*` skill for detailed procedures.

## Non-Negotiable Rules

1. **Clean-Room `EPL-2.0`:** Never copy AGPL code from external AGPL repositories; keep `SPDX-License-Identifier: EPL-2.0` headers on all files.
2. **Secrets Hygiene:** Never commit or log AWS keys, OIDC/SAML secrets, `SCIM_BEARER_TOKEN`, `CHE_SSH_RELAY_TOKEN`, SSH private keys, or `.signing.key`.
3. **SSH & Storage Invariants:**
   - Use `cmd.StdinPipe()` (never `cmd.Stdin = ch`) in `pkg/agent/sshserver.go`.
   - Pass `--host-key-file` and run `ensureAgentLocked()` on startup/`Start()` in `pkg/workspaces/manager.go`.
   - Use `PATCH` (`application/merge-patch+json`) on `ResourceQuota` `409 Conflict` and `?gracePeriodSeconds=0` on Pod stop in `pkg/workspaces/k8s_storage.go`.
   - Call `Quotas.SuspendCompute()` on `Stop()` (retaining dedicated PVC `StorageGiB`) and `Quotas.Release()` only on `Delete()`.
4. **Browser IDE & Identity Safety:** Keep Browser VS Code bound to `127.0.0.1` behind `/ide/<workspace>/` owner checks; persist `.signing.key` alongside `oidc.enc`/`saml.enc`; enforce OIDC PKCE `S256`, SAML 5m `InResponseTo` replay protection, mandatory `SCIM_BEARER_TOKEN`, and `/v1/scim/revoked` active-session revocation.
5. **Verification Gate:** Always pass `GOPROXY=off make check` and run `make clean` before committing.
