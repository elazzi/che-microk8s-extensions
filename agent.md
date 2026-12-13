<!-- SPDX-License-Identifier: EPL-2.0 -->

# Agent Session Context & Lessons Learned (`che-microk8s-extensions`)

Use this file to bootstrap a new coding/operations session with full architectural context, exact file locations, live-verified benchmarks, and every hard-won pitfall discovered during end-to-end AWS MicroK8s + Chrome CDP verification.

---

## 1. Repository Baseline & Hard Constraints

- **Repository:** `elazzi/che-microk8s-extensions` (`main`, clean-room **EPL-2.0** — never copy AGPLv3 code from external AGPL repositories).
- **Go Toolchain:** `go 1.26.12`, offline builds/tests (`GOPROXY=off`), minimal `go.mod` (`lib/pq`, `yaml/v3`, `x/crypto` only — keep zero-dependency discipline).
- **Quality Gates:** `GOPROXY=off go test -race ./...` must pass with `>= 85.0%` direct statement coverage on statement-bearing packages.
- **GitHub OAuth Constraint:** Do **not** create `.github/workflows/` files (the user's GitHub OAuth token lacks `workflow` scope and the user confirmed GitHub Actions workflows are not needed).
- **Zero-Secret Rule:** Never commit `terraform.tfvars`, `*.tfstate*`, `generated/`, `*.ovpn`, `*.pem`, `secrets.env`, or `bin/`/`dist/` binaries. Never print raw passwords or tokens in responses.
- **AWS Lab State:** Currently **DESTROYED** (`40` resources torn down via `tofu destroy`, `\$0/hr` ongoing). Always ask before destroying a running lab.

---

## 2. Capabilities & Key File Map

### Storage & Isolated `in-pod` Runtime
- **Zero-Dependency Sparse `ext4` Disk-Image CSI Driver:** [cmd/che-nfs-ext4-csi/main.go](cmd/che-nfs-ext4-csi/main.go), [cmd/che-nfs-ext4-csi/main_test.go](cmd/che-nfs-ext4-csi/main_test.go), [deploy/extensions/nfs-ext4-csi.yaml](deploy/extensions/nfs-ext4-csi.yaml)
  - Uses Go 1.26 stdlib `http.Protocols.SetUnencryptedHTTP2(true)` (`h2c` gRPC) + minimal protobuf wire helpers — zero external gRPC dependencies.
  - Maps each RWO workspace PVC (`StorageClass/che-nfs-ext4`) to a sparse `ext4` image (`/srv/che-shared-nfs/disks/<pv>.img`) loop-mounted on the worker node onto `/projects`.
  - Preserves `PodSecurity=restricted` and unique non-root UIDs `[100000, 599999]` in per-user `<user>-<hash8>-che` namespaces.
  - **Live benchmark:** `2,000` tiny files created in **`0.22s`** (`10G` sparse image consuming only `69M` on NFS), with clean Stop/Start persistence and automatic `.img` deletion on workspace delete.
- **Isolated Workspace Container Image:** [Dockerfile.workspace](Dockerfile.workspace) (`docker.io/library/che-workspace:v2.0.2`)
  - Includes `openjdk-21-jdk-headless` (`JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64`), `maven`, `python3`, `git`, `curl`, `openssh-client`, **`openssh-sftp-server`**, **OpenVSCode Server `v1.95.3`** (`/opt/openvscode-server`), `chmod 0666 /etc/passwd`, and `/usr/local/bin/che-agent`.
  - Pod command in [pkg/workspaces/k8s_storage.go](pkg/workspaces/k8s_storage.go) registers `che:x:$(id -u):$(id -g):Che Workspace:/projects/.home:/bin/bash` in `/etc/passwd` on boot, launches `openvscode-server` on `0.0.0.0:3100` (`--server-base-path "$CHE_IDE_BASE_PATH"`), and execs `che-agent` (`--ssh-addr 0.0.0.0:2222 --http-addr 0.0.0.0:13333`).

### Enterprise Administration, Naming & Zero-Trust Security
- **Server-Enforced Canonical Naming:** `CanonicalWorkspaceName(actor, rawCustom)` in [pkg/workspaces/manager.go](pkg/workspaces/manager.go) unconditionally enforces **`<username>-<uid>-<customtext>`** from the authenticated UPN (`ws.UID == <uid>`), preventing prefix spoofing even via raw `curl`. UI live preview in [cmd/che-console/ui/index.html](cmd/che-console/ui/index.html).
- **Zero-Trust Per-Namespace K8s `NetworkPolicy`:** `ensureWorkspaceNetworkPolicy` in [pkg/workspaces/k8s_storage.go](pkg/workspaces/k8s_storage.go) reconciles `NetworkPolicy/che-workspace-isolation` (`POST`, `PUT` on `409`, errors propagated), blocking cross-namespace lateral movement and Cloud IMDS (`169.254.169.254/32`) while permitting SSH (`:2222`), OpenVSCode (`:3100`), agent telemetry (`:13333`), and shared app ports (`3000–9999`). RBAC granted in [deploy/extensions/namespace-and-rbac.yaml](deploy/extensions/namespace-and-rbac.yaml), [charts/che-microk8s-extensions/templates/rbac.yaml](charts/che-microk8s-extensions/templates/rbac.yaml), and [terraform/aws-private-vpn-lab/templates/cloud-init.sh.tftpl](terraform/aws-private-vpn-lab/templates/cloud-init.sh.tftpl).
- **OCI Container Image Registry Allowlist (`allowed_image_registries`):** Enforced in both [pkg/templates/registry.go](pkg/templates/registry.go) (`Publish`) and [pkg/workspaces/manager.go](pkg/workspaces/manager.go) (`Create`, auditing `security.image_registry.denied`).
- **Port-Share Visibility Ceiling & Dynamic PodIP Resolution:** [pkg/portshare/portshare.go](pkg/portshare/portshare.go) enforces `max_port_share_level` (`owner` < `group` < `authenticated` < `public`, auditing `portshare.policy.denied`) and dynamically resolves live `pod_ip` on `ServeShare` and `List` so shares survive Stop/Start and node rescheduling. Non-owner **Revoke** buttons are hidden in UI.
- **Instant User Suspend Kill-Switch:** `POST /v1/ws/stop-by-owner` in [pkg/workspaces/manager.go](pkg/workspaces/manager.go) + `Suspend`/`Reactivate` in **Users & Groups -> User Directory** revokes active sessions (`401` on next request) and stops all running workspaces owned by that user while preserving PVCs.
- **SIEM Audit Export & Security Posture Scorecard:** `GET /v1/audit?limit=500&format=csv|jsonl` in [pkg/audit/audit.go](pkg/audit/audit.go) + 6-pill live scorecard in **Audit & Sessions**.
- **Guided UI:** 3-step Template Builder with 4 quick-start blueprints (`Go`, `Python`, `Java 21/IntelliJ`, `Node/TS`) and cube0ps-style inline **Add a new user** panel in [cmd/che-console/ui/index.html](cmd/che-console/ui/index.html).

### 400-Session HA Scalability & Observability
- **32-Worker Concurrent Heartbeat Scraper & Single-Flush Persistence:** `pollInPodHeartbeats` in [cmd/che-lifecycle-controller/app.go](cmd/che-lifecycle-controller/app.go) scrapes running `in-pod` agents (`http://<podIP>:13333/telemetry`) concurrently and calls `RecordActivityBatch` in [pkg/lifecycle/controller.go](pkg/lifecycle/controller.go) — **1 DB write per sweep cycle instead of 400** (verified by [pkg/lifecycle/batch_scale_test.go](pkg/lifecycle/batch_scale_test.go)).
- **Connection Pools:** [pkg/store/pgstore.go](pkg/store/pgstore.go) defaults to `MaxOpenConns: 64` (configurable via `CHE_PG_MAX_OPEN_CONNS`) / `MaxIdleConns: 32`. [cmd/che-console/ide_proxy.go](cmd/che-console/ide_proxy.go) attaches a shared `http.Transport` (`MaxIdleConns: 512`, `MaxIdleConnsPerHost: 128`, `IdleConnTimeout: 90s`).
- **Prometheus Metrics:** `GET /metrics` (admin proxy: `/api/lifecycle/metrics`) in [cmd/che-lifecycle-controller/app.go](cmd/che-lifecycle-controller/app.go) exposes `che_workspaces_total`, `che_workspaces_running`, `che_portshares_active`, `che_ha_is_leader`, `che_heartbeat_poll_duration_seconds`, and `che_heartbeat_polled_pods`.
- **Live Load Proof:** `400 / 400 HTTP 200 OK` (`331.4 req/s`, `p50=316.7ms`, `p95=884.9ms`) over VPN on a single `t3.large`; 3 simultaneous Chrome BrowserContexts booted 3 canonical `che-nfs-ext4` Java workspaces + Browser IDEs in **`4.9s`**.

### IDE & Workstation Onboarding
- **Self-Service Installer:** [cmd/che-console/cli_install.go](cmd/che-console/cli_install.go) serves `/cli/install.sh`, `/cli/install.ps1`, `/cli/SHA256SUMS`, and allowlisted 6-platform `che-ssh-auth` binaries. Automatically sets `UserKnownHostsFile /dev/null` + `StrictHostKeyChecking no` on `Host che.*` (prevents `MitmPortForwardingDisabled` on pod restarts) and writes `"remote.SSH.localServerDownload": "always"` to VS Code `settings.json` for zero-egress transfer.
- **Multi-Window VS Code & IntelliJ:** Open in VS Code uses `vscode://vscode-remote/ssh-remote+che.<ws>/projects?windowId=_blank` (opens a separate window per click). IntelliJ uses `jetbrains-gateway://connect#...`. Both auto-start stopped workspaces.

---

## 3. Hard-Won Pitfalls & Lessons Learned (Avoid Re-Hitting!)

1. **OpenSSH 9+/10+ `scp` Defaults to SFTP Subsystem:**
   - VS Code's `remote.SSH.localServerDownload: "always"` uses `scp`, which on OpenSSH 9+/10+ invokes `subsystem "sftp"`.
   - `che-agent` requires **both** `/usr/lib/openssh/sftp-server` (`openssh-sftp-server` package) **and** the pod's arbitrary non-root UID `[100000, 599999]` registered in `/etc/passwd` — otherwise `sftp-server` exits immediately with `No user found for uid <N>`.
2. **Direct NFSv4 Folder Mounts Are Too Slow for `vscode-server` & Break `subPath`:**
   - Multiple `subPath` mounts on NFSv4 cause `CreateContainerConfigError: failed to prepare subPath`.
   - Unpacking 4,500 tiny `vscode-server` files over direct NFSv4 takes 2–3 minutes.
   - **Solution:** Use single `/projects` mount (`HOME=/projects/.home`) backed by `StorageClass/che-nfs-ext4` (sparse `ext4` disk image loop-mounted by `che-nfs-ext4-csi`).
3. **Never Cap `lab_resource_cap` Memory Below `2Gi`:**
   - A `256Mi` container memory limit causes immediate cgroup OOM-thrashing / unresponsive UI the moment a user clicks **"Yes, I trust the authors"** in VS Code (OpenVSCode + Extension Host need ~400–600 MiB).
   - Keep `requests: 100m / 128Mi` for tight lab packing, with `limits: 2000m / 2Gi`.
4. **OpenVSCode `--server-base-path /ide/<ws>` Trailing-Slash Quirk:**
   - OpenVSCode Server returns `200` for `/ide/<ws>` and `404` for `/ide/<ws>/`.
   - `cmd/che-console/ide_proxy.go` strips the trailing slash on root `/ide/<ws>/` requests for `in-pod` workspaces.
5. **Workspace Status Is Lowercase (`"running"` / `"stopped"`):**
   - Always compare `ws.Status` with `strings.EqualFold(ws.Status, "running")`, never `== "Running"`.
6. **AWS IAM Constraints in the `eu-west-1` Lab Account:**
   - The lab IAM user lacks `logs:CreateLogGroup` and `elasticfilesystem:*`.
   - Always set `enable_vpn_cloudwatch_logs = false` and `enable_shared_nfs = true` (dedicated `100 GiB` encrypted `gp3` EBS exported via private NFSv4) in `terraform.tfvars`.
7. **Chrome CDP Testing Patterns:**
   - Launch a fresh isolated headless Chromium per test run (`--headless=new --no-sandbox --disable-gpu --remote-debugging-port=9223 --user-data-dir=/tmp/che-cdp-... --window-size=1440,960`) with `trap 'kill $CHROME_PID' EXIT` (port `9222` on the host may be the user's own browser returning `404` on `/json/version`).
   - On `/login`, click `#login-btn` rather than calling `form.submit()` (the login page uses a JS `submit` listener).
   - Remember Console API routes: `/api/lifecycle/v1/ws`, `/api/lifecycle/v1/shares`, `/api/lifecycle/v1/audit?format=csv|jsonl`, `/api/lifecycle/v1/deployment-settings`, `/api/lifecycle/v1/builds/logs?workspace=...`, `/api/lifecycle/metrics`, and `/admin/users`.
   - Remember `onboard-workstation.sh` signs the local lab cert with both `admin@corp.internal` and `dev@corp.internal` principals; to test cryptographic SSH rejection, test against a 3rd user's workspace (e.g., `attacker@corp.internal`).

---

## 4. Quick Commands for a New Session

```bash
# Offline test & build (all 11 binaries)
GOPROXY=off go test -race ./...
GOPROXY=off make build

# Spin up the private AWS VPN lab (credentials via AWS_PROFILE / aws sso login only)
cd terraform/aws-private-vpn-lab
cp terraform.tfvars.example terraform.tfvars
tofu init && tofu apply

# Connect OpenVPN & fetch generated credentials on demand
sudo openvpn --config "$(tofu output -raw ovpn_config_path)"
tofu output -raw console_url
tofu output -raw bootstrap_admin_password ; echo
tofu output -raw bootstrap_dev_password ; echo

# Tear down cleanly ($0/hr)
tofu destroy -auto-approve
```

---

## 5. Suggested Next Priorities for Production (>400 Users)

1. **Normalized Per-Row PostgreSQL Tables + PgBouncer + `LISTEN/NOTIFY`:** Migrate `sessions`, `workspaces`, and `audit_events` from whole-blob JSONB `SaveJSON` to per-row tables to eliminate multi-replica write contention during 9:00 AM login storms.
2. **Private Internal OCI Registry (Harbor / Mirror):** Replace manual `microk8s ctr image import` across worker nodes and pin `allowed_image_registries` to it.
3. **Production Storage & TLS 1.3:** Cut over to Dell PowerStore CSI (or AWS FSx for OpenZFS / EFS Provisioned Throughput) and CA-signed TLS 1.3 certificates end-to-end.
