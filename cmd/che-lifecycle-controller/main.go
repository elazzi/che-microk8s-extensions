// SPDX-License-Identifier: EPL-2.0

// Command che-lifecycle-controller is the Eclipse Che Enterprise control plane: workspace
// CRUD, quotas, groups, templates, port shares, SCIM, insights, MCP and the PostgreSQL 16 HA
// state store shared by every active-active replica.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/autotls"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		log.Fatalf("che-lifecycle-controller: %v", err)
	}
}

// parseConfig parses CLI flags (with environment defaults) into a lifecycleConfig.
func parseConfig(args []string, errOut io.Writer) (lifecycleConfig, error) {
	fs := flag.NewFlagSet("che-lifecycle-controller", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var c lifecycleConfig
	fs.StringVar(&c.Addr, "addr", envFirstOrDefault([]string{"LIFECYCLE_ADDR", "LIFECYCLE_LISTEN_ADDR"}, "127.0.0.1:8090"), "HTTP listen address for activity heartbeats and control-plane API")
	fs.StringVar(&c.InternalAPIToken, "internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Shared secret required in X-Che-Internal-Token for internal control-plane API calls")
	fs.StringVar(&c.AgentHeartbeatToken, "agent-heartbeat-token", os.Getenv("CHE_AGENT_HEARTBEAT_TOKEN"), "Dedicated least-privilege token accepted only on POST /v1/activity heartbeats")
	fs.StringVar(&c.ExtAuthKey, "extauth-encryption-key", os.Getenv("EXTAUTH_ENCRYPTION_KEY"), "AES-256-GCM passphrase for extauth state (defaults to the internal API token; per-node 0600 .extauth.key fallback in --state-dir)")
	fs.BoolVar(&c.DevAllowUnauthSCIM, "dev-allow-unauthenticated-scim", envBool("CHE_DEV_ALLOW_UNAUTHENTICATED_SCIM", false), "Allow unauthenticated /scim/v2/* in isolated local dev when --scim-token is unset")
	fs.DurationVar(&c.DefaultIdleTTL, "default-idle-ttl", envFirstDuration([]string{"LIFECYCLE_DEFAULT_IDLE_TTL", "LIFECYCLE_IDLE_TTL"}, lifecycle.DefaultIdleTTL), "Default inactivity timeout before autostopping workspaces")
	fs.DurationVar(&c.DefaultMaxLifetime, "default-max-lifetime", envFirstDuration([]string{"LIFECYCLE_MAX_DEADLINE", "LIFECYCLE_MAX_LIFETIME"}, lifecycle.DefaultMaxLifetime), "Default hard compliance deadline for running workspaces")
	fs.DurationVar(&c.CheckInterval, "check-interval", envFirstDuration([]string{"LIFECYCLE_SWEEP_INTERVAL", "LIFECYCLE_CHECK_INTERVAL"}, lifecycle.DefaultCheckInterval), "Sweep interval for autostop and cron autostart evaluation")
	fs.StringVar(&c.AuditFile, "audit-file", os.Getenv("AUDIT_LOG_FILE"), "Path to append-only JSONL SIEM audit log file")
	fs.StringVar(&c.StateDir, "state-dir", os.Getenv("LIFECYCLE_STATE_DIR"), "Optional directory for local state files (file datastore mode, PostgreSQL auto-migration seeds)")
	fs.StringVar(&c.NotifyWebhookURL, "notify-webhook-url", os.Getenv("NOTIFY_WEBHOOK_URL"), "Optional webhook URL (Teams/Slack/generic) for lifecycle and security notifications")
	fs.StringVar(&c.SCIMBearerToken, "scim-token", os.Getenv("SCIM_BEARER_TOKEN"), "Bearer token protecting Azure Entra ID /scim/v2/* provisioning endpoints (fails closed if empty)")
	fs.StringVar(&c.RelayAuthToken, "relay-token", os.Getenv("CHE_SSH_RELAY_TOKEN"), "Bearer token (or active che_sa_* service account token) required at /v1/ssh-relay/<ws> HTTP Upgrade edge")
	fs.StringVar(&c.TLSCert, "tls-cert", os.Getenv("LIFECYCLE_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
	fs.StringVar(&c.TLSKey, "tls-key", os.Getenv("LIFECYCLE_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	fs.BoolVar(&c.AutoTLS, "auto-tls", envBool("LIFECYCLE_AUTO_TLS", false), "Auto-generate a self-signed ECDSA P-256 TLS 1.3 certificate when --tls-cert/--tls-key are unset")
	fs.StringVar(&c.AutoTLSDir, "auto-tls-dir", os.Getenv("LIFECYCLE_AUTO_TLS_DIR"), "Directory to persist auto-generated TLS 1.3 cert/key (defaults to --state-dir)")
	fs.StringVar(&c.WorkspacesRoot, "workspaces-root", os.Getenv("CHE_WORKSPACES_ROOT"), "Optional directory where newly created workspaces store persistent /projects folders")
	fs.StringVar(&c.AgentBin, "agent-bin", os.Getenv("CHE_AGENT_BIN"), "Optional che-agent binary path spawned per newly created workspace")
	fs.StringVar(&c.CAPubKeyFile, "ca-pubkey-file", os.Getenv("CHE_SSH_CA_PUBKEY_FILE"), "Optional SSH CA public key passed to spawned che-agent instances")
	fs.StringVar(&c.SchedulesFile, "schedules-file", os.Getenv("LIFECYCLE_SCHEDULES_FILE"), "Optional YAML file defining cron autostart schedules")
	fs.StringVar(&c.KubeAPIURL, "kube-api-url", os.Getenv("KUBE_API_URL"), "Optional explicit Kubernetes API server URL (defaults to in-cluster ServiceAccount config)")
	fs.StringVar(&c.KubeBearerToken, "kube-token", os.Getenv("KUBE_BEARER_TOKEN"), "Optional bearer token when --kube-api-url is specified")
	fs.BoolVar(&c.KubeInsecureTLS, "kube-insecure-skip-tls-verify", envBool("KUBE_INSECURE_SKIP_TLS_VERIFY", false), "Skip TLS certificate hostname check for local loopback Kubernetes API (e.g. MicroK8s 127.0.0.1:16443)")
	fs.StringVar(&c.KubeCAFile, "kube-ca-file", os.Getenv("KUBE_CA_FILE"), "Optional Kubernetes CA certificate PEM file")
	fs.StringVar(&c.StorageClass, "workspace-storage-class", envFirstOrDefault([]string{"CHE_WORKSPACE_STORAGE_CLASS"}, "powerstore-ext4"), "Kubernetes StorageClass used for dedicated per-workspace ReadWriteOnce PVCs (Deployment Settings override this live)")
	fs.BoolVar(&c.LabResourceCap, "lab-resource-cap", envBool("CHE_LAB_RESOURCE_CAP", false), "Cap K8s workspace Pod container requests/limits to 500m/256Mi for single-node lab VMs")
	fs.StringVar(&c.AgentExecMode, "agent-execution-mode", envFirstOrDefault([]string{"CHE_AGENT_EXECUTION_MODE"}, "local-process"), "Workspace che-agent execution mode: in-pod (multi-node 300-user cluster) or local-process")
	fs.StringVar(&c.WorkspaceImage, "workspace-image", envFirstOrDefault([]string{"CHE_WORKSPACE_IMAGE"}, ""), "Container image used for isolated in-pod Kubernetes workspaces")
	fs.StringVar(&c.DatabaseMode, "database-mode", envFirstOrDefault([]string{"CHE_DATABASE_MODE"}, "file"), "Control-plane persistence mode: file (single-node default) or postgres (3+ replica HA)")
	fs.StringVar(&c.DatabaseURL, "database-url", os.Getenv("CHE_DATABASE_URL"), "PostgreSQL connection URL when --database-mode=postgres (fails closed if unreachable)")
	fs.StringVar(&c.ReplicaID, "replica-id", envFirstOrDefault([]string{"CHE_REPLICA_ID", "HOSTNAME"}, "che-lifecycle-0"), "Unique replica identifier used for distributed HA leader leases")
	fs.BoolVar(&c.DryRun, "dry-run", envBool("LIFECYCLE_DRY_RUN", false), "Log DevWorkspace stop/start actions without patching Kubernetes")
	fs.BoolVar(&c.DormancyEnabled, "dormancy-enabled", envBool("CHE_DORMANCY_ENABLED", false), "Run the leader-only FinOps dormancy -> optional PowerStore snapshot -> auto-delete reconciler")
	fs.DurationVar(&c.DormancyAfter, "dormancy-after", envFirstDuration([]string{"CHE_DORMANCY_AFTER"}, 14*24*time.Hour), "Inactivity before a workspace is marked dormant")
	fs.DurationVar(&c.DormancyGrace, "dormancy-grace", envFirstDuration([]string{"CHE_DORMANCY_GRACE"}, 7*24*time.Hour), "Grace period between dormancy and automatic deletion")
	if err := fs.Parse(args); err != nil {
		return lifecycleConfig{}, err
	}
	return c, nil
}

// validateKubeAPIURL checks that an explicit --kube-api-url is a well-formed http(s) URL with a host.
func validateKubeAPIURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid --kube-api-url %q: %w", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("invalid --kube-api-url %q: must include http(s) scheme and host", raw)
	}
	return nil
}

// newDeps resolves production infrastructure: Kubernetes patcher, storage provisioner.
func newDeps(cfg lifecycleConfig, out io.Writer) (lifecycleDeps, error) {
	var deps lifecycleDeps
	deps.AuditMirror = out
	if strings.TrimSpace(cfg.KubeAPIURL) != "" {
		if err := validateKubeAPIURL(cfg.KubeAPIURL); err != nil {
			return deps, err
		}
	}
	switch {
	case cfg.DryRun:
		deps.Patcher = &lifecycle.DryRunPatcher{}
	case cfg.KubeAPIURL != "":
		p, err := lifecycle.NewK8sWorkspacePatcher(cfg.KubeAPIURL, cfg.KubeBearerToken, nil)
		if err != nil {
			return deps, fmt.Errorf("initialize explicit K8s patcher: %w", err)
		}
		deps.Patcher = p
	default:
		p, err := lifecycle.NewInClusterK8sPatcher()
		if err != nil {
			return deps, fmt.Errorf("initialize in-cluster K8s patcher (use --dry-run or --kube-api-url outside MicroK8s): %w", err)
		}
		deps.Patcher = p
	}

	if strings.TrimSpace(cfg.KubeAPIURL) != "" {
		prov, err := workspaces.NewHTTPK8sStorageProvisioner(cfg.KubeAPIURL, cfg.KubeBearerToken, cfg.KubeInsecureTLS, cfg.KubeCAFile)
		if err != nil {
			return deps, fmt.Errorf("initialize K8s storage provisioner: %w", err)
		}
		deps.K8sStorage = prov
	} else if host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")); host != "" && !cfg.DryRun {
		port := envFirstOrDefault([]string{"KUBERNETES_SERVICE_PORT"}, "443")
		tokBytes, _ := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
		if prov, err := workspaces.NewHTTPK8sStorageProvisioner("https://"+host+":"+port, strings.TrimSpace(string(tokBytes)), false, "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); err == nil {
			deps.K8sStorage = prov
		}
	}
	return deps, nil
}

// run parses args, builds the control plane, serves HTTP(S), and shuts down when ctx ends.
func run(ctx context.Context, args []string, out io.Writer) error {
	cfg, err := parseConfig(args, io.Discard)
	if err != nil {
		return err
	}
	deps, err := newDeps(cfg, out)
	if err != nil {
		return err
	}
	app, err := buildLifecycleHandler(cfg, deps)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := app.Close(); cerr != nil {
			log.Printf("close lifecycle app: %v", cerr)
		}
	}()

	if cfg.TLSCert == "" && cfg.TLSKey == "" && cfg.AutoTLS {
		dir := strings.TrimSpace(cfg.AutoTLSDir)
		if dir == "" {
			dir = strings.TrimSpace(cfg.StateDir)
		}
		certPath, keyPath, tlsErr := autotls.EnsureSelfSignedCert(dir, "Eclipse Che Lifecycle Controller (Auto-TLS)")
		if tlsErr != nil {
			return fmt.Errorf("auto-tls setup: %w", tlsErr)
		}
		cfg.TLSCert, cfg.TLSKey = certPath, keyPath
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", cfg.Addr, err)
	}
	log.Printf("che-lifecycle-controller listening on %s (idleTTL=%s maxLifetime=%s checkInterval=%s internalAuth=%v dryRun=%v tls=%v db=%s)",
		cfg.Addr, cfg.DefaultIdleTTL, cfg.DefaultMaxLifetime, cfg.CheckInterval, strings.TrimSpace(cfg.InternalAPIToken) != "", cfg.DryRun, cfg.TLSCert != "", app.haStore.Mode())
	return serve(ctx, app, ln, cfg)
}

// serve runs the app's background loops and the HTTP server on ln until ctx is cancelled.
func serve(ctx context.Context, app *lifecycleApp, ln net.Listener, cfg lifecycleConfig) error {
	httpServer := &http.Server{
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		app.Run(runCtx)
	}()
	go func() {
		<-runCtx.Done()
		shutdownCtx, c := context.WithTimeout(context.Background(), 10*time.Second)
		defer c()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("shutdown lifecycle server: %v", err)
		}
	}()

	var serveErr error
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		serveErr = httpServer.ServeTLS(ln, cfg.TLSCert, cfg.TLSKey)
	} else {
		serveErr = httpServer.Serve(ln)
	}
	cancel()
	<-done
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("lifecycle server error: %w", serveErr)
	}
	return nil
}
