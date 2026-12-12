---
name: che-identity-and-rbac
description: >-
  Configures, extends, and troubleshoots Microsoft Entra ID OIDC (PKCE S256 + nonce + JWKS),
  XSW-hardened zero-dependency SAML 2.0 SP, SCIM 2.0 provisioning with instant session
  revocation, bcrypt local auth, pkg/netguard SSRF protection, default-deny Admission
  Webhook template/Pod RBAC, and DNS-pinned GitHub Copilot Enterprise L7 egress enforcement.
  Use when working on authentication, SSO, SCIM, SSRF/CSRF, group ACLs, or AI policy controls.
---
<!-- SPDX-License-Identifier: EPL-2.0 -->

# Che Enterprise Identity, SSO, SCIM, AppSec & Copilot RBAC (`v2.0.1`)

Use this skill when modifying or debugging authentication, SSO, SCIM revocation, SSRF/CSRF defenses, admission webhooks, or GitHub Copilot Enterprise egress controls.

## 1. Console Local Auth, CSRF/Headers & Proxy Trust (`cmd/che-console/auth.go`)

- **`bcrypt` & Form Login:** `POST /login` parses `application/x-www-form-urlencoded` (`email` & `password`), stores passwords as `bcrypt` hashes in `0600` `users.json` (never hardcoded in binaries; auto-generates a `0600` bootstrap admin password if unconfigured), and enforces per-IP/account `HTTP 429` brute-force rate limiting.
- **No `HttpOnly` Bypass:** Never expose `session_token` in `/login` JSON, `sessionStorage`, or `?_cs=` URLs. Sessions use `HttpOnly; SameSite=Lax` (`Secure` under TLS) cookies carrying a revocable `jti` invalidated server-side on `POST /logout`. Retain the `250ms` `fetch('/', { credentials: 'same-origin' })` in-place SPA mount fallback for IDE webviews (`Antigravity/2.35.2`) that suppress `303` redirects.
- **Forwarded Header Spoofing Block:** `--trust-forwarded-headers` defaults to `false`. Client `X-Forwarded-Email` / `X-Forwarded-Groups` are ignored and stripped unless `--trust-forwarded-headers=true` AND remote IP matches `--trusted-proxy-cidrs`—and `isUserRevoked(email)` is **always** enforced.

## 2. Microsoft Entra ID OIDC & `pkg/netguard` SSRF Guard (`cmd/che-console/oidc.go`, `pkg/sshca`)

- **Flow:** Authorization Code + RFC 7636 **PKCE (`S256`)** + HMAC-bound **`nonce`** + RS256 JWKS verification (`RSA >= 2048` bits, mandatory `iss` and `aud` validation).
- **Discovery & SSRF Protection:** All OIDC discovery, token, and JWKS fetches use `pkg/netguard.NewSafeHTTPClient` (blocking Cloud IMDS `169.254.0.0/16`, `fd00:ec2::/32`, `fe80::/10`, private subnets, and control-plane loopback ports), enforce `https://` endpoints, verify `doc.Issuer == configuredIssuer`, and omit raw upstream error bodies.
- **Encrypted State:** `oidc.enc` and `saml.enc` use AES-256-GCM keyed by `.signing.key` (`0600`). Back up `.signing.key` alongside `oidc.enc`/`saml.enc`.

## 3. XSW-Hardened Zero-Dependency SAML 2.0 SP (`pkg/samlsp`, `cmd/che-console/saml.go`)

- **Never Use Regex XMLDSig + Full-Doc `xml.Unmarshal`:** `pkg/samlsp` parses SAML responses in a single-pass `RawToken()` DOM tree (`err != io.EOF` rejected, `<!DOCTYPE>`/`<!ENTITY>` forbidden, at most `1` `<Assertion>` and `1` `<Signature>`, duplicate `ID` attributes rejected, `#WithComments` C14N and `<NameID>` comments rejected, SHA-256+ and RSA `>= 2048` required).
- **Subtree Unmarshaling & Claims:** Unmarshals `<Assertion>` strictly from the canonicalized verified signed subtree bytes; requires non-nil `<Conditions>` + `<AudienceRestriction>` matching `EntityID`, verifies `Destination == ACSURL` and `SubjectConfirmationData` (`Recipient == ACSURL`, `NotOnOrAfter`), tracks consumed Assertion `ID`s in a replay ledger, and checks `isUserRevoked(email)` before issuing a session.

## 4. SCIM 2.0 & Instant Active-Session + SSH CA Revocation (`pkg/scim`, `pkg/sshca`)

- **Fail-Closed Bearer Auth:** `/scim/v2/*` fails closed (`HTTP 401`) if `SCIM_BEARER_TOKEN` is unset.
- **Persistent Revocation:** Both deactivated (`active=false`) and `DELETE`d SCIM users persist in `scim.json` and appear in `GET /v1/scim/revoked` (queried via `X-Che-Internal-Token` by both `che-console` and `che-ssh-ca`, immediately dropping active browser cookies and blocking new SSH cert issuance).

## 5. Default-Deny Policy Webhook & DNS-Pinned Copilot Firewall (`pkg/policy`, `pkg/copilotproxy`)

1. **`che-policy-webhook`:** Intercepts `DevWorkspace`, `v1/Pod`, and `pods/ephemeralcontainers` in workspace namespaces (`--require-catalog-template=true`), inspects `containers`, `initContainers`, `ephemeralContainers`, `commands[].exec.env`, and `envFrom` for BYO AI keys, strips lowercase `no_proxy`/`http_proxy`/`https_proxy`, rejects privileged/`hostNetwork`/`hostPath`/root `pod-overrides`, stamps `automountServiceAccountToken: false` + `app: che-workspace`, and requires `POLICY_STAMP_SECRET` from a K8s `Secret` across multi-replica deployments.
2. **`che-copilot-egress-proxy` + NetworkPolicies:** Rejects raw IP literals, uses a DNS-pinning dialer blocking `169.254.0.0/16` and private/loopback IPs (avoiding DNS rebinding), protects `/v1/pods` & `/v1/audit` with `X-Che-Internal-Token`, and pairs with order-10 Calico `GlobalNetworkPolicy` blocking Cloud IMDS cluster-wide.

## Verification Commands

```bash
GOPROXY=off go test -race ./pkg/netguard/... ./cmd/che-console/... ./cmd/che-lifecycle-controller/... ./pkg/samlsp/... ./pkg/scim/... ./pkg/sshca/... ./pkg/policy/... ./pkg/copilotproxy/...
```
