# Day-2 Operations Runbook — Eclipse Che on Ubuntu MicroK8s

## 1. Onboarding a New Azure Entra ID Group for a Workspace Template
1. Assign the Entra ID Security Group to the Eclipse Che Enterprise Application in Azure Portal so its Object ID (`<OID>`) is emitted in the user's OIDC `groups` claim.
2. Add `"entra-group:<OID>"` to:
   - `che-policy-webhook-config` (`policy.yaml` -> `templates.<name>.allowedEntraGroups`)
   - The `DevWorkspaceTemplate` annotation `rbac.che.eclipse.org/allowed-entra-groups` in namespace `che-templates` (for `elazzi/che-dashboard` UI filtering).
3. Verify admission with `microk8s kubectl -n che-extensions logs deploy/che-policy-webhook`.

## 2. Granting or Revoking GitHub Copilot Enterprise Access
- **Grant:** Add the developer to the Entra ID Copilot Security Group (`OID_COPILOT_ENTERPRISE`), which syncs their GitHub Copilot Enterprise seat via EMU/SCIM and causes `che-policy-webhook` to stamp `ai.che.eclipse.org/copilot-access: "true"` on their next workspace start.
- **Revoke:** Remove the user from `OID_COPILOT_ENTERPRISE` and restart their workspace pod. Calico `NetworkPolicy` immediately blocks access to `che-copilot-egress-proxy:3128`.
- **Audit blocked AI attempts:**
  ```bash
  microk8s kubectl -n che-extensions exec deploy/che-lifecycle-controller -- \
    wget -qO- 'http://127.0.0.1:8090/v1/audit?action=copilot.egress.denied&limit=50'
  ```

## 3. Dell PowerStore CSI PVC Expansion & Snapshots
- **Online volume expansion** (`powerstore-ext4` has `allowVolumeExpansion: true`):
  ```bash
  microk8s kubectl -n alice-che patch pvc <pvc-name> \
    -p '{"spec":{"resources":{"requests":{"storage":"60Gi"}}}}'
  ```
- **Instant PowerStore thin-clone snapshot:**
  ```bash
  ./scripts/snapshot-workspace.sh alice-che java-api-dev
  ```

## 4. Rotating Webhook TLS & OpenSSH User CA Keys
```bash
./scripts/rotate-certs.sh
./scripts/verify-live-cluster.sh
```

## 5. Emergency Break-Glass SSH Access
Set `CHE_SSH_ADMIN_PRINCIPALS=sre-breakglass@corp.example` in the `che-agent` container env via `CheCluster` / `DevWorkspaceOperatorConfig`. Break-glass access still requires a valid short-lived Entra ID OpenSSH certificate signed by `che-ssh-ca` and is logged to the JSONL audit trail.
