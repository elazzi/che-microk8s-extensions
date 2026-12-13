// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/agent"
)

type agentConfig struct {
	SSHAddr            string
	HTTPAddr           string
	CAPubKeyInline     string
	CAPubKeyFile       string
	HostKeyFile        string
	OwnerUPN           string
	AdminPrincipals    string
	WorkspaceName      string
	Namespace          string
	LifecycleURL       string
	HeartbeatInterval  time.Duration
	DefaultShell       string
	WorkDir            string
	StartupScriptsFile string
	DotfilesRepo       string
	PostStartScript    string
	ProbePortsSpec     string
}

type agentBoundAddrs struct {
	HTTPAddr string
	SSHAddr  string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], nil); err != nil {
		log.Fatalf("che-agent: %v", err)
	}
}

func parseConfig(args []string) (agentConfig, error) {
	fs := flag.NewFlagSet("che-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var cfg agentConfig
	fs.StringVar(&cfg.SSHAddr, "ssh-addr", envOrDefault("CHE_AGENT_SSH_ADDR", "0.0.0.0:2222"), "SSH listen address on routable pod IPv4")
	fs.StringVar(&cfg.HTTPAddr, "http-addr", envOrDefault("CHE_AGENT_HTTP_ADDR", "127.0.0.1:3333"), "Local HTTP address for /activity/tick, /telemetry, /scripts/status, and /healthz")
	fs.StringVar(&cfg.CAPubKeyInline, "ca-pubkey", os.Getenv("CHE_SSH_CA_PUBKEY"), "Trusted che-ssh-ca OpenSSH public key string")
	fs.StringVar(&cfg.CAPubKeyFile, "ca-pubkey-file", os.Getenv("CHE_SSH_CA_PUBKEY_FILE"), "Path to trusted che-ssh-ca OpenSSH public key file")
	fs.StringVar(&cfg.HostKeyFile, "host-key-file", os.Getenv("CHE_SSH_HOST_KEY_FILE"), "Optional path to persist the SSH host Ed25519 private key")
	fs.StringVar(&cfg.OwnerUPN, "owner-upn", os.Getenv("CHE_WORKSPACE_OWNER_UPN"), "Required Entra ID UPN principal authorized to connect")
	fs.StringVar(&cfg.AdminPrincipals, "admin-principals", os.Getenv("CHE_SSH_ADMIN_PRINCIPALS"), "Optional comma-separated break-glass admin principals")
	fs.StringVar(&cfg.WorkspaceName, "workspace", firstNonEmpty(os.Getenv("CHE_WORKSPACE_NAME"), os.Getenv("DEVWORKSPACE_NAME"), "unknown"), "DevWorkspace name")
	fs.StringVar(&cfg.Namespace, "namespace", firstNonEmpty(os.Getenv("CHE_WORKSPACE_NAMESPACE"), os.Getenv("DEVWORKSPACE_NAMESPACE"), "default"), "Kubernetes namespace")
	fs.StringVar(&cfg.LifecycleURL, "lifecycle-url", os.Getenv("CHE_LIFECYCLE_URL"), "che-lifecycle-controller base URL for POST /v1/activity")
	fs.DurationVar(&cfg.HeartbeatInterval, "heartbeat-interval", envDurationOrDefault("CHE_ACTIVITY_INTERVAL", 30*time.Second), "Activity heartbeat interval")
	fs.StringVar(&cfg.DefaultShell, "shell", os.Getenv("CHE_AGENT_SHELL"), "Shell executable for SSH sessions")
	fs.StringVar(&cfg.WorkDir, "workdir", os.Getenv("CHE_AGENT_WORKDIR"), "Default working directory for SSH sessions")
	fs.StringVar(&cfg.StartupScriptsFile, "startup-scripts-file", os.Getenv("CHE_AGENT_STARTUP_SCRIPTS_FILE"), "Optional YAML file defining DAG-ordered startup LifecycleScripts")
	fs.StringVar(&cfg.DotfilesRepo, "dotfiles-repo", os.Getenv("CHE_DOTFILES_REPO"), "Optional personal Git dotfiles repository cloned into $HOME/.dotfiles on startup")
	fs.StringVar(&cfg.PostStartScript, "post-start-script", os.Getenv("CHE_POST_START_SCRIPT"), "Optional template post-start shell script executed asynchronously on startup")
	fs.StringVar(&cfg.ProbePortsSpec, "probe-ports", os.Getenv("CHE_AGENT_PROBE_PORTS"), "Optional comma-separated name=port list probed by GET /telemetry (e.g. ssh=2222,che-code=3100)")

	if err := fs.Parse(args); err != nil {
		return agentConfig{}, err
	}
	return cfg, nil
}

func run(ctx context.Context, args []string, ready chan<- agentBoundAddrs) error {
	cfg, err := parseConfig(args)
	if err != nil {
		return err
	}
	return runAgent(ctx, cfg, ready)
}

func runAgent(ctx context.Context, cfg agentConfig, ready chan<- agentBoundAddrs) error {
	caPubKey, err := loadCAPublicKey(cfg.CAPubKeyInline, cfg.CAPubKeyFile)
	if err != nil {
		return fmt.Errorf("load CA public key failed: %w", err)
	}

	var admins []string
	for _, p := range strings.Split(cfg.AdminPrincipals, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			admins = append(admins, p)
		}
	}

	tracker := agent.NewActivityTracker(cfg.WorkspaceName, cfg.Namespace, cfg.OwnerUPN)
	scriptRunner := agent.NewScriptRunner(cfg.DefaultShell, cfg.WorkDir)
	probePorts := parseProbePorts(cfg.ProbePortsSpec)

	sshSrv, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:      cfg.SSHAddr,
		CAPublicKey:     caPubKey,
		OwnerUPN:        cfg.OwnerUPN,
		AdminPrincipals: admins,
		HostKeyPath:     cfg.HostKeyFile,
		DefaultShell:    cfg.DefaultShell,
		WorkDir:         cfg.WorkDir,
		Tracker:         tracker,
	})
	if err != nil {
		return fmt.Errorf("init SSH server failed: %w", err)
	}

	httpLn, err := net.Listen("tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen HTTP %s: %w", cfg.HTTPAddr, err)
	}

	httpSrv := &http.Server{
		Addr:              httpLn.Addr().String(),
		Handler:           agent.NewHTTPHandlerWithOptions(tracker, scriptRunner, probePorts),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	heartbeatDone := tracker.StartHeartbeatLoop(runCtx, agent.HeartbeatConfig{
		LifecycleURL: cfg.LifecycleURL,
		Interval:     cfg.HeartbeatInterval,
	})

	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		log.Printf("che-agent: local HTTP server listening on %s (/activity/tick, /telemetry, /scripts/status, /healthz)", httpLn.Addr().String())
		if err := httpSrv.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("che-agent: HTTP server error: %v", err)
			cancel()
		}
	}()

	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		<-runCtx.Done()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	waitAll := func() {
		cancel()
		bgWG.Wait()
		<-heartbeatDone
	}

	if bootstrap := buildBootstrapScripts(cfg.DotfilesRepo, cfg.PostStartScript); len(bootstrap) > 0 {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			log.Printf("che-agent: running %d bootstrap hook(s) (dotfiles/post_start) asynchronously", len(bootstrap))
			if _, err := scriptRunner.RunDAG(runCtx, bootstrap); err != nil {
				log.Printf("che-agent: bootstrap hooks finished with error: %v", err)
			}
		}()
	}

	if strings.TrimSpace(cfg.StartupScriptsFile) != "" {
		scripts, err := loadStartupScripts(strings.TrimSpace(cfg.StartupScriptsFile))
		if err != nil {
			waitAll()
			return fmt.Errorf("load startup scripts failed: %w", err)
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
			if _, err := scriptRunner.RunDAG(runCtx, scripts); err != nil {
				waitAll()
				return fmt.Errorf("blocking startup script failed: %w", err)
			}
		} else {
			bgWG.Add(1)
			go func() {
				defer bgWG.Done()
				log.Printf("che-agent: running %d DAG startup scripts asynchronously", len(scripts))
				if _, err := scriptRunner.RunDAG(runCtx, scripts); err != nil {
					log.Printf("che-agent: startup scripts finished with error: %v", err)
				}
			}()
		}
	}

	sshBound, err := sshSrv.Start(runCtx)
	if err != nil {
		waitAll()
		return fmt.Errorf("SSH server failed: %w", err)
	}
	log.Printf("che-agent: SSH server listening on %s (owner=%s)", sshBound.String(), cfg.OwnerUPN)
	if ready != nil {
		ready <- agentBoundAddrs{HTTPAddr: httpLn.Addr().String(), SSHAddr: sshBound.String()}
	}

	sshSrv.Wait()
	waitAll()
	return nil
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

func buildBootstrapScripts(dotfilesRepo, postStartScript string) []agent.LifecycleScript {
	var scripts []agent.LifecycleScript
	if repo := strings.TrimSpace(dotfilesRepo); repo != "" && (strings.HasPrefix(repo, "https://") || strings.HasPrefix(repo, "git@")) && !strings.ContainsAny(repo, " \t\r\n;|&$`()<>'\"\\") {
		scripts = append(scripts, agent.LifecycleScript{
			Name:    "dotfiles",
			Timeout: 2 * time.Minute,
			Command: fmt.Sprintf(
				`if [ ! -d "$HOME/.dotfiles/.git" ]; then git clone --depth 1 '%s' "$HOME/.dotfiles"; fi && if [ -x "$HOME/.dotfiles/install.sh" ]; then "$HOME/.dotfiles/install.sh"; fi`,
				repo,
			),
		})
	}
	if ps := strings.TrimSpace(postStartScript); ps != "" {
		scripts = append(scripts, agent.LifecycleScript{
			Name:    "post-start",
			Timeout: 5 * time.Minute,
			Command: ps,
		})
	}
	return scripts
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
