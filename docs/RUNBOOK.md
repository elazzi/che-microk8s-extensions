<!-- SPDX-License-Identifier: EPL-2.0 -->

# Day-2 Operations Runbook — Eclipse Che Enterprise Extensions (`v2.0.0`)

> For initial deployment topologies, component matrices, and visual architecture infographics, start with **[DEPLOYMENT_GUIDE.md](DEPLOYMENT_GUIDE.md)**.

## 1. Configuring Microsoft Entra ID OIDC (`PKCE S256`) & SAML 2.0 SSO

### 1.1 Microsoft Entra ID OIDC (`oidc.enc`)
1. Register an Enterprise Application in Microsoft Entra ID:
   - **Web Redirect URI:** `https://<che-host>/auth/oidc/callback` (and `https://che.<domain>/oauth/callback` if running `che-gateway`).
   - **Groups claim:** Configure **Groups assigned to the application** (`Group ID / OID`) to prevent Microsoft's >200-group overage omission.
2. Open **`che-console` -> Settings & Auth -> Microsoft Entra ID OIDC**, enter `Tenant ID`, `Client ID`, `Client Secret`, `Redirect URL`, and click **Save & Test Discovery**.
3. `che-console` enforces RFC 7636 **PKCE (`S256`)**, RS256 JWKS verification, and encrypts credentials to `--oidc-file` (`oidc.enc`) using AES-256-GCM keyed by `.signing.key` (`0600`) in the same state directory.
   - **Critical rule:** Back up `.signing.key` alongside `oidc.enc` and `saml.enc`. Deleting `.signing.key` invalidates AES-256-GCM decryption on daemon restart.

### 1.2 SAML 2.0 SP (`saml.enc`)
1. Download SP Metadata XML from `GET /auth/saml/metadata` (`EntityID` + HTTP-POST ACS `/auth/saml/acs`).
2. Upload the SP metadata to your SAML 2.0 IdP (Microsoft Entra Enterprise App SAML, Okta, ADFS, Keycloak) and copy the IdP SSO Redirect URL and PEM X.509 signing certificate into **Settings & Auth -> SAML 2.0 Single Sign-On**.
3. `che-console` validates RSA-SHA256/RSA-SHA1 XMLDSig signatures, audience/time bounds, and a 5-minute `InResponseTo` replay ledger, then auto-syncs SAML group attributes into `pkg/groups` (`POST /v1/groups/sync`).

---

## 2. SCIM 2.0 Provisioning & Emergency Session Revocation

- **Mandatory Bearer Token:** Always configure `SCIM_BEARER_TOKEN` (`--scim-token`) on `che-lifecycle-controller`. Unauthenticated requests to `/scim/v2/*` fail closed with `HTTP 401`.
- **Instant Active-Session Kill Switch:**
  - **Via SCIM 2.0 (Entra Deprovisioning):** Sending `PATCH /scim/v2/Users/<id>` with `active: false` (or `DELETE`) records the UPN in `/v1/scim/revoked`. `che-console` polls `/v1/scim/revoked` and immediately drops active browser cookies (`HTTP 200 -> 401`).
  - **Via Admin Emergency API / CLI:**
    ```bash
    curl -fsS -b admin.cookies -H "Content-Type: application/json" \
      -d '{"email":"compromised.user@corp.internal"}' \
      https://<che-host>/admin/revoke-user
    ```

---

## 3. Onboarding Entra ID / SAML Groups & Default-Deny Catalog Templates

1. `che-policy-webhook` runs with `--require-catalog-template=true` by default: unlabeled `DevWorkspace` CRs without `che.microk8s.io/template` (or `che.eclipse.org/devworkspace-template-name`) are rejected (`HTTP 403`).
2. Register or update templates via **Console -> Templates & Modules** (`POST /api/lifecycle/v1/templates`) or `che-policy-webhook-config`, specifying `allowed_entra_groups` and `copilot_policy` (`group-required` or `disabled`).
3. Verify webhook admission logs:
   ```bash
   microk8s kubectl -n che-extensions logs deploy/che-policy-webhook
   ```

---

## 4. Per-User Storage Quotas & Dedicated Per-Workspace `ReadWriteOnce` PVCs

Every workspace created when `--kube-api-url` is configured on `che-lifecycle-controller` provisions:
- Isolated collision-proof per-user namespace **`<user>-<hash8>-che`** (`pod-security.kubernetes.io/enforce=restricted`, verified against `che.microk8s.io/owner-upn`)
- Per-namespace **`RoleBinding/che-workspace-manager`** (binding `ClusterRole/che-workspace-manager` strictly inside `*-che` namespaces, enforced by `ValidatingAdmissionPolicy/che-deny-lifecycle-reserved-namespaces` — note: admission `operations` must be `["CREATE", "UPDATE", "DELETE"]`, never `"PATCH"`)
- Kubernetes **`ResourceQuota/user-storage-quota`** (`requests.storage`, `persistentvolumeclaims`, `limits.cpu`, `limits.memory`)
- Dedicated per-workspace `ReadWriteOnce` **`PersistentVolumeClaim/ws-<name>-pvc`** on `--workspace-storage-class` (`powerstore-ext4` with optional `MaxClones: 32` `VolumeSnapshot` thin-clone `dataSource`, or `microk8s-hostpath`)
- Non-root **`Pod/ws-<name>`** (deterministic unique kernel `UID` in `[100000, 599999]`, `automountServiceAccountToken: false`, `seccompProfile: RuntimeDefault`) mounting persistent `projects`, `vscode-server`, and `cache` `subPath`s

### 4.1 Setting Per-Group vs. Per-User Storage Quota Overrides
- **Per-User Override (highest precedence):** Use **Quotas & SCIM -> Per-User Storage & Compute Quota Overrides** or REST:
  ```bash
  curl -fsS -b admin.cookies -H "Content-Type: application/json" \
    -d '{"user_upn":"alice@corp.internal","max_workspaces":5,"max_cpu":32,"max_memory_gib":64,"max_storage_gib":250}' \
    https://<che-host>/api/lifecycle/v1/quotas/users
  ```
- **Inspect Live Developer Usage (including Stopped Volumes):**
  ```bash
  curl -fsS -b user.cookies https://<che-host>/api/lifecycle/v1/quotas/usage
  ```

### 4.2 Stopped Workspace Storage Retention vs. Deletion
- **Stop (`POST /api/lifecycle/v1/ws/<name>/stop`):** Terminates `Pod/ws-<name>` (`?gracePeriodSeconds=0`) and frees vCPU/RAM (`Quotas.SuspendCompute`), while keeping `pvc/ws-<name>-pvc` **`Bound`** and counted against `max_storage_gib`.
- **Delete (`DELETE /api/lifecycle/v1/ws/<name>`):** Deletes both `Pod/ws-<name>` and `pvc/ws-<name>-pvc` and releases `StorageGiB`.
- **Online Dell PowerStore PVC Expansion & Snapshots:**
  ```bash
  microk8s kubectl -n alice-corp-internal-che patch pvc ws-java-api-pvc \
    -p '{"spec":{"resources":{"requests":{"storage":"80Gi"}}}}'
  ./scripts/snapshot-workspace.sh alice-corp-internal-che java-api
  ```

---

## 5. Granting or Revoking GitHub Copilot Enterprise Access

- **Grant:** Add the user to `OID_COPILOT_ENTERPRISE` (or `local-copilot` in lab). `che-policy-webhook` stamps `ai.che.eclipse.org/copilot-access: "true"` + HMAC policy stamp and injects `HTTPS_PROXY` pointing to `che-copilot-egress-proxy:3128`.
- **Revoke:** Remove the user from `OID_COPILOT_ENTERPRISE` and restart the workspace pod. Zero-trust `NetworkPolicy` blocks `:3128` immediately.
- **Audit Blocked BYO AI & Egress Attempts:**
  ```bash
  curl -fsS 'http://127.0.0.1:18090/v1/audit?action=copilot.egress.denied&limit=50'
  ```

---

## 6. Wildcard SSH Relay, Host Key Persistence & Browser IDE Isolation

- **Persistent Workspace SSH Host Keys:** `pkg/workspaces` passes `--host-key-file <workspace-dir>/ssh_host_ed25519_key` to `che-agent` and runs `ensureAgentLocked` on controller startup/`Start()` so VS Code Remote-SSH never triggers `REMOTE HOST IDENTIFICATION HAS CHANGED` or `502 Bad Gateway` across restarts.
- **Relay Edge Token (`--relay-token`):** Keep `CHE_SSH_RELAY_TOKEN` configured on `che-lifecycle-controller` (`--relay-token`) and exported on developer clients (or issue `che_sa_*` Service Account tokens via `/v1/service-accounts`).
- **Browser IDE Isolation:** Keep `openvscode-server` / `che-code` bound strictly to `127.0.0.1:13100` (`--vscode-upstream http://127.0.0.1:13100 --vscode-web-url /ide/`). Never expose `:13100` on `0.0.0.0`; all browser IDE traffic must traverse `che-console`'s owner-checked `/ide/<workspace>/` proxy.

---

## 7. Rotating Webhook TLS & OpenSSH User CA Keys

```bash
./scripts/rotate-certs.sh
./scripts/verify-live-cluster.sh
```
