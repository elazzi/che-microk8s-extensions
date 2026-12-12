---
name: che-identity-and-rbac
description: >-
  Configures, extends, and troubleshoots Microsoft Entra ID OIDC (PKCE S256 + JWKS),
  zero-dependency SAML 2.0 SP, SCIM 2.0 provisioning with instant session revocation,
  Enterprise Groups sync, default-deny Admission Webhook template RBAC, and GitHub
  Copilot Enterprise-only L7 egress enforcement. Use when working on authentication,
  SSO, SCIM, group ACLs, or AI policy controls.
---

# Che Enterprise Identity, SSO, SCIM & Copilot RBAC

Use this skill when modifying or debugging authentication, group synchronization, template admission policy, or GitHub Copilot Enterprise egress controls.

## 1. Microsoft Entra ID OIDC (`cmd/che-console/oidc.go`, `pkg/sshca`)

- **Flow:** Authorization Code + RFC 7636 **PKCE (`S256`)** (`code_verifier` stored in short-lived `HttpOnly` state cookie) + RS256 JWKS token signature verification (`sshca.OIDCVerifierConfig`).
- **Encrypted Persistence:** Credentials save to `--oidc-file` (`oidc.enc`) encrypted with AES-256-GCM using `a.SigningSecret`.
- **Critical Lesson:** `ensureSecret()` in `cmd/che-console/auth.go` persists `.signing.key` (`0600`) in the same directory as `oidc.enc`. Never delete `.signing.key` without re-saving OIDC/SAML config, or startup decryption will fail with `cipher: message authentication failed`.
- **Group Claims:** Configure Entra App Registration to emit **Groups assigned to the application** (`Group ID / OID`) to avoid Microsoft's >200-group overage omission.

## 2. Zero-Dependency SAML 2.0 SP (`pkg/samlsp`, `cmd/che-console/saml.go`)

- **Endpoints:**
  - `GET /auth/saml/metadata` — SP Metadata XML (`EntityID` + HTTP-POST ACS URL)
  - `GET /auth/saml/login` — Deflate + Base64 HTTP-Redirect `AuthnRequest` (registers request ID in a 5-minute TTL replay map)
  - `POST /auth/saml/acs` — Verifies RSA-SHA256 / RSA-SHA1 XMLDSig against IdP X.509 PEM cert, validates `InResponseTo`, `Audience`, `NotBefore`/`NotOnOrAfter`, JIT-creates/updates user, and syncs groups via `POST /v1/groups/sync`
  - `GET/POST /admin/saml` — Admin UI config persisted to AES-256-GCM `saml.enc`

## 3. SCIM 2.0 & Instant Active-Session Revocation (`pkg/scim`, `cmd/che-console/auth.go`)

- **Bearer Protection:** Always pass `--scim-token` (`SCIM_BEARER_TOKEN`) to `che-lifecycle-controller`; unauthenticated `/scim/v2/*` calls must return `HTTP 401`.
- **Instant Session Kill Switch:**
  - Deactivating (`PATCH active=false`) or deleting a user in `/scim/v2/Users/<id>` adds their UPN to `pkg/scim` revocation state exposed at `GET /v1/scim/revoked`.
  - `che-console` syncs `/v1/scim/revoked` (and supports direct `POST /admin/revoke-user`) so `currentUser(r)` immediately rejects existing signed cookies (`HTTP 200 -> 401`).

## 4. Default-Deny Template Webhook & 4-Layer Copilot Enterprise Firewall

1. **`che-policy-webhook` (`pkg/policy`):**
   - Keep `--require-catalog-template=true` (default): unlabeled `DevWorkspace` CRs missing `che.microk8s.io/template` or `che.eclipse.org/devworkspace-template-name` are denied (`HTTP 403`).
   - Rejects any container env containing BYO AI keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, etc.).
   - Stamps `ai.che.eclipse.org/copilot-access: "true"` + HMAC `ai.che.eclipse.org/policy-stamp` only when the user belongs to `OID_COPILOT_ENTERPRISE` and template `copilotPolicy != "disabled"`.
2. **Zero-Trust `NetworkPolicy` + `che-copilot-egress-proxy` (`pkg/copilotproxy`):**
   - Only pods labeled `ai.che.eclipse.org/copilot-access: "true"` can reach `:3128`.
   - `che-copilot-egress-proxy` enforces `enterprise_domain_only: true`, blocking `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, and public `github.com` with `HTTP 403`.

## Verification Commands

```bash
GOPROXY=off go test -race ./cmd/che-console/... ./pkg/samlsp/... ./pkg/scim/... ./pkg/groups/... ./pkg/policy/... ./pkg/copilotproxy/...
```
