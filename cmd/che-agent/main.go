// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/agent"
)

func main() {
	var (
		sshAddr            = flag.String("ssh-addr", envOrDefault("CHE_AGENT_SSH_ADDR", "0.0.0.0:2222"), "SSH listen address on routable pod IPv4")
		httpAddr           = flag.String("http-addr", envOrDefault("CHE_AGENT_HTTP_ADDR", "127.0.0.1:3333"), "Local HTTP address for /activity/tick, /telemetry, /scripts/status, and /healthz")
		caPubKeyInline     = flag.String("ca-pubkey", os.Getenv("CHE_SSH_CA_PUBKEY"), "Trusted che-ssh-ca OpenSSH public key string")
		caPubKeyFile       = flag.String("ca-pubkey-file", os.Getenv("CHE_SSH_CA_PUBKEY_FILE"), "Path to trusted che-ssh-ca OpenSSH public key file")
		hostKeyFile        = flag.String("host-key-file", os.Getenv("CHE_SSH_HOST_KEY_FILE"), "Optional path to persist the SSH host Ed25519 private key")
		ownerUPN           = flag.String("owner-upn", os.Getenv("CHE_WORKSPACE_OWNER_UPN"), "Required Entra ID UPN principal authorized to connect")
		adminPrincipals    = flag.String("admin-principals", os.Getenv("CHE_SSH_ADMIN_PRINCIPALS"), "Optional comma-separated break-glass admin principals")
		workspaceName      = flag.String("workspace", firstNonEmpty(os.Getenv("CHE_WORKSPACE_NAME"), os.Getenv("DEVWORKSPACE_NAME"), "unknown"), "DevWorkspace name")
		namespace          = flag.String("namespace", firstNonEmpty(os.Getenv("CHE_WORKSPACE_NAMESPACE"), os.Getenv("DEVWORKSPACE_NAMESPACE"), "default"), "Kubernetes namespace")
		lifecycleURL       = flag.String("lifecycle-url", os.Getenv("CHE_LIFECYCLE_URL"), "che-lifecycle-controller base URL for POST /v1/activity")
		heartbeatInterval  = flag.Duration("heartbeat-interval", envDurationOrDefault("CHE_ACTIVITY_INTERVAL", 30*time.Second), "Activity heartbeat interval")
		defaultShell       = flag.String("shell", os.Getenv("CHE_AGENT_SHELL"), "Shell executable for SSH sessions")
		workDir            = flag.String("workdir", os.Getenv("CHE_AGENT_WORKDIR"), "Default working directory for SSH sessions")
		startupScriptsFile = flag.String("startup-scripts-file", os.Getenv("CHE_AGENT_STARTUP_SCRIPTS_FILE"), "Optional YAML file defining DAG-ordered startup LifecycleScripts")
		probePortsSpec     = flag.String("probe-ports", os.Getenv("CHE_AGENT_PROBE_PORTS"), "Optional comma-separated name=port list probed by GET /telemetry (e.g. ssh=2222,che-code=3100)")
	)
	flag.Parse()

	caPubKey, err := loadCAPublicKey(*caPubKeyInline, *caPubKeyFile)
	if err != nil {
		log.Fatalf("che-agent: load CA public key failed: %v", err)
	}

	var admins []string
	for _, p := range strings.Split(*adminPrincipals, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			admins = append(admins, p)
		}
	}

	tracker := agent.NewActivityTracker(*workspaceName, *namespace, *ownerUPN)
	scriptRunner := agent.NewScriptRunner(*defaultShell, *workDir)
	probePorts := parseProbePorts(*probePortsSpec)

	sshSrv, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:      *sshAddr,
		CAPublicKey:     caPubKey,
		OwnerUPN:        *ownerUPN,
		AdminPrincipals: admins,
		HostKeyPath:     *hostKeyFile,
		DefaultShell:    *defaultShell,
		WorkDir:         *workDir,
		Tracker:         tracker,
	})
	if err != nil {
		log.Fatalf("che-agent: init SSH server failed: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *httpAddr,
		Handler:           agent.NewHTTPHandlerWithOptions(tracker, scriptRunner, probePorts),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	heartbeatDone := tracker.StartHeartbeatLoop(ctx, agent.HeartbeatConfig{
		LifecycleURL: *lifecycleURL,
		Interval:     *heartbeatInterval,
	})

	go func() {
		log.Printf("che-agent: local HTTP server listening on %s (/activity/tick, /telemetry, /scripts/status, /healthz)", *httpAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("che-agent: HTTP server error: %v", err)
			stop()
		}
	}()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	if strings.TrimSpace(*startupScriptsFile) != "" {
		scripts, err := loadStartupScripts(strings.TrimSpace(*startupScriptsFile))
		if err != nil {
			log.Fatalf("che-agent: load startup scripts failed: %v", err)
		}
		blocksLogin := false
		for _, sc := range scripts {
			if sc.StartBlocksLogin {
				blocksLogin = true
				break
			}
		}
		if blocksLogin {
			log.Printf("che-agent: running %d DAG startup scripts (start_blocks_login=true) before opening SSH", len(scripts))
			if _, err := scriptRunner.RunDAG(ctx, scripts); err != nil {
				log.Fatalf("che-agent: blocking startup script failed: %v", err)
			}
		} else {
			go func() {
				log.Printf("che-agent: running %d DAG startup scripts asynchronously", len(scripts))
				if _, err := scriptRunner.RunDAG(ctx, scripts); err != nil {
					log.Printf("che-agent: startup scripts finished with error: %v", err)
				}
			}()
		}
	}

	if err := sshSrv.ListenAndServe(ctx); err != nil {
		log.Fatalf("che-agent: SSH server failed: %v", err)
	}
	<-heartbeatDone
}

func loadStartupScripts(path string) ([]agent.LifecycleScript, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Scripts []agent.LifecycleScript `yaml:"scripts"`
	}
	if err := yaml.Unmarshal(raw, &doc); err == nil && len(doc.Scripts) > 0 {
		return doc.Scripts, nil
	}
	var list []agent.LifecycleScript
	if err := yaml.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func parseProbePorts(spec string) map[string]int {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	out := make(map[string]int)
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, portStr, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		p, err := strconv.Atoi(strings.TrimSpace(portStr))
		if err != nil || p <= 0 || p > 65535 {
			continue
		}
		out[strings.TrimSpace(name)] = p
	}
	return out
}

func loadCAPublicKey(inline, filePath string) (ssh.PublicKey, error) {
	raw := strings.TrimSpace(inline)
	if raw == "" && strings.TrimSpace(filePath) != "" {
		data, err := os.ReadFile(strings.TrimSpace(filePath))
		if err != nil {
			return nil, fmt.Errorf("read CA public key file %q: %w", filePath, err)
		}
		raw = strings.TrimSpace(string(data))
	}
	if raw == "" {
		return nil, errors.New("CHE_SSH_CA_PUBKEY or CHE_SSH_CA_PUBKEY_FILE must be set")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("parse CA public key: %w", err)
	}
	return pub, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}
