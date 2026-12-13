// SPDX-License-Identifier: EPL-2.0

// Command che-console serves a clean-room EPL-2.0 Enterprise developer
// console SPA backed live by che-lifecycle-controller and che-agent APIs.
package main

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

//go:embed ui/index.html
var uiFS embed.FS

// consoleVersion is the released che-console / che-microk8s-extensions version
// surfaced in /healthz, /auth/me, the console top bar and the /login card.
const consoleVersion = "v2.0.2"

func sanitizeVSCodeWebURL(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "/ide/"
	}
	if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") {
		return v
	}
	if u, err := url.Parse(v); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return v
	}
	return "/ide/"
}

// jsonEscapedStringBody returns the JSON-encoded inner body of s (without surrounding quotes),
// safely escaping ", \, control chars, and < / > / & (\u003c, \u003e, \u0026) for <script> literals.
func jsonEscapedStringBody(s string) string {
	raw, err := json.Marshal(s)
	if err != nil || len(raw) < 2 {
		return ""
	}
	return string(raw[1 : len(raw)-1])
}

func newConsoleHandler(lifecycleURL, agentURL, vscodeWebURL, vscodeSSHURI string, vscodeUpstream ...string) http.Handler {
	mux := http.NewServeMux()
	safeWebURL := sanitizeVSCodeWebURL(vscodeWebURL)

	if len(parseLifecycleUpstreams(lifecycleURL)) > 0 {
		lcProxy := newHALifecycleReverseProxy(lifecycleURL)
		mux.Handle("/api/lifecycle/", http.StripPrefix("/api/lifecycle", lcProxy))
		mux.Handle("/share/", lcProxy)
	}
	if u, err := url.Parse(strings.TrimRight(agentURL, "/")); err == nil && u.Host != "" {
		ap := httputil.NewSingleHostReverseProxy(u)
		origAgentDirector := ap.Director
		ap.Director = func(req *http.Request) {
			origAgentDirector(req)
			// Never forward control-plane internal token or console cookies to che-agent.
			req.Header.Del("X-Che-Internal-Token")
			req.Header.Del("Cookie")
		}
		mux.Handle("/api/agent/", http.StripPrefix("/api/agent", ap))
	}
	upstream := "http://127.0.0.1:13100"
	if len(vscodeUpstream) > 0 && strings.TrimSpace(vscodeUpstream[0]) != "" {
		upstream = strings.TrimSpace(vscodeUpstream[0])
	}
	ideProxy := newAuthenticatedIDEProxy(upstream, lifecycleURL)
	mux.Handle("/ide/", ideProxy)
	mux.Handle("/cli/", newCLIInstallHandler(defaultCLIBinDir(), os.Getenv("CHE_CONSOLE_PUBLIC_BASE_URL"), os.Getenv("CHE_SSH_RELAY_PUBLIC_URL"), os.Getenv("CHE_SSH_CA_PUBLIC_URL")))

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		rep := consoleReplicaID()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Che-Console-Replica", rep)
		_, _ = io.WriteString(w, `{"status":"ok","component":"che-console","version":"`+consoleVersion+`","console_replica":"`+jsonEscapedStringBody(rep)+`"}`)
	})

	mcpPublicURL := "/api/lifecycle/mcp"
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Che-Console-Replica", consoleReplicaID())
		if isOpenVSCodeAssetOrUpgrade(r) {
			ideProxy.ServeHTTP(w, r)
			return
		}
		raw, err := uiFS.ReadFile("ui/index.html")
		if err != nil {
			http.Error(w, "ui missing", http.StatusInternalServerError)
			return
		}
		html := string(raw)
		html = strings.ReplaceAll(html, "__VSCODE_WEB_URL__", jsonEscapedStringBody(safeWebURL))
		html = strings.ReplaceAll(html, "__VSCODE_SSH_URI__", jsonEscapedStringBody(vscodeSSHURI))
		html = strings.ReplaceAll(html, "__MCP_PUBLIC_URL__", jsonEscapedStringBody(mcpPublicURL))
		html = strings.ReplaceAll(html, "__CONSOLE_VERSION__", jsonEscapedStringBody(consoleVersion))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, html)
	})
	return mux
}

func envOr(k, fb string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fb
}

type consoleCLIConfig struct {
	Addr                  string
	LBOnlyUpstreams       string
	LifecycleURL          string
	InternalAPIToken      string
	PublicBaseURL         string
	TrustForwardedHeaders bool
	TrustedProxyCIDRs     string
	AgentURL              string
	VSCodeWebURL          string
	VSCodeUpstream        string
	VSCodeSSHURI          string
	TLSCert               string
	TLSKey                string
	AutoTLS               bool
	AutoTLSDir            string
	RequireAuth           bool
	AuthUsers             string
	UsersFile             string
	BootstrapPassFile     string
	OIDCFile              string
	SAMLFile              string
	AdminGroups           string
	AuthSecret            string
	OIDCIssuer            string
	OIDCClientID          string
}

func parseConsoleFlags(args []string) (consoleCLIConfig, error) {
	fs := flag.NewFlagSet("che-console", flag.ContinueOnError)
	var cfg consoleCLIConfig
	fs.StringVar(&cfg.Addr, "addr", envOr("CHE_CONSOLE_ADDR", "127.0.0.1:18088"), "HTTP listen address")
	fs.StringVar(&cfg.LBOnlyUpstreams, "lb-only-upstreams", os.Getenv("CHE_LB_ONLY_UPSTREAMS"), "Optional comma-separated upstream URLs; when set, runs strictly as a zero-dependency L7 HTTP/SSE/WebSocket HA load balancer")
	fs.StringVar(&cfg.LifecycleURL, "lifecycle-url", envOr("CHE_LIFECYCLE_URL", "http://127.0.0.1:18090"), "che-lifecycle-controller base URL (or comma-separated HA pool)")
	fs.StringVar(&cfg.InternalAPIToken, "internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Shared X-Che-Internal-Token used to authenticate to che-lifecycle-controller")
	fs.StringVar(&cfg.PublicBaseURL, "public-base-url", os.Getenv("CHE_CONSOLE_PUBLIC_BASE_URL"), "Canonical external base URL (e.g. https://che.corp.internal) for OIDC/SAML callbacks and CSRF Origin checks")
	fs.BoolVar(&cfg.TrustForwardedHeaders, "trust-forwarded-headers", strings.EqualFold(envOr("CHE_CONSOLE_TRUST_FORWARDED_HEADERS", "false"), "true"), "Trust X-Forwarded-Email and X-Forwarded-Groups only when client IP matches --trusted-proxy-cidrs")
	fs.StringVar(&cfg.TrustedProxyCIDRs, "trusted-proxy-cidrs", envOr("CHE_CONSOLE_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128"), "Comma-separated CIDRs of trusted ingress proxies when --trust-forwarded-headers=true")
	fs.StringVar(&cfg.AgentURL, "agent-url", envOr("CHE_AGENT_URL", "http://127.0.0.1:13333"), "che-agent HTTP base URL")
	fs.StringVar(&cfg.VSCodeWebURL, "vscode-web-url", envOr("CHE_VSCODE_WEB_URL", "/ide/"), "Browser VS Code Web URL (defaults to authenticated /ide/<workspace>/ reverse proxy)")
	fs.StringVar(&cfg.VSCodeUpstream, "vscode-upstream", envOr("CHE_VSCODE_UPSTREAM", "http://127.0.0.1:13100"), "Loopback OpenVSCode Server upstream protected behind /ide/<workspace>/")
	fs.StringVar(&cfg.VSCodeSSHURI, "vscode-ssh-uri", envOr("CHE_VSCODE_SSH_URI", "vscode://vscode-remote/ssh-remote+che.local-dev/projects"), "Native Windows VS Code Remote-SSH URI")
	fs.StringVar(&cfg.TLSCert, "tls-cert", os.Getenv("CHE_CONSOLE_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
	fs.StringVar(&cfg.TLSKey, "tls-key", os.Getenv("CHE_CONSOLE_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	fs.BoolVar(&cfg.AutoTLS, "auto-tls", strings.EqualFold(envOr("CHE_CONSOLE_AUTO_TLS", "false"), "true"), "Auto-generate a self-signed ECDSA P-256 TLS 1.3 certificate when --tls-cert/--tls-key are not set")
	fs.StringVar(&cfg.AutoTLSDir, "auto-tls-dir", os.Getenv("CHE_CONSOLE_AUTO_TLS_DIR"), "Directory to persist auto-generated TLS 1.3 certificate and 0600 private key")
	fs.BoolVar(&cfg.RequireAuth, "require-auth", envOr("CHE_CONSOLE_REQUIRE_AUTH", "true") != "false", "Require OIDC/SAML/session authentication for Console UI and APIs")
	fs.StringVar(&cfg.AuthUsers, "auth-users", os.Getenv("CHE_CONSOLE_AUTH_USERS"), "Optional semicolon-separated email:password_or_bcrypt:group1,group2 entries")
	fs.StringVar(&cfg.UsersFile, "users-file", envOr("CHE_CONSOLE_USERS_FILE", ""), "Optional path to persist Admin-managed bcrypt users.json across restarts")
	fs.StringVar(&cfg.BootstrapPassFile, "bootstrap-password-file", os.Getenv("CHE_CONSOLE_BOOTSTRAP_PASSWORD_FILE"), "Optional 0600 file path where a generated one-time bootstrap admin password is written when no users/SSO exist")
	fs.StringVar(&cfg.OIDCFile, "oidc-file", envOr("CHE_CONSOLE_OIDC_FILE", ""), "Optional path to persist AES-256-GCM encrypted Entra ID OIDC config (oidc.enc)")
	fs.StringVar(&cfg.SAMLFile, "saml-file", envOr("CHE_CONSOLE_SAML_FILE", ""), "Optional path to persist AES-256-GCM encrypted SAML 2.0 SP config (saml.enc)")
	fs.StringVar(&cfg.AdminGroups, "admin-groups", envOr("CHE_CONSOLE_ADMIN_GROUPS", "che-admins"), "Comma-separated Entra ID groups granted Platform Admin panel access")
	fs.StringVar(&cfg.AuthSecret, "auth-secret", os.Getenv("CHE_CONSOLE_AUTH_SECRET"), "HMAC secret for signing HttpOnly session cookies (persisted to 0600 .signing.key if omitted)")
	fs.StringVar(&cfg.OIDCIssuer, "oidc-issuer", os.Getenv("ENTRA_OIDC_ISSUER"), "Optional Azure Entra ID OIDC issuer URL")
	fs.StringVar(&cfg.OIDCClientID, "oidc-client-id", os.Getenv("ENTRA_CLIENT_ID"), "Optional Azure Entra ID OIDC client ID")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func buildConsoleServer(cfg consoleCLIConfig) (*http.Server, error) {
	if strings.TrimSpace(cfg.LBOnlyUpstreams) != "" {
		return &http.Server{
			Addr:              cfg.Addr,
			Handler:           newHAPassthroughReverseProxy(cfg.LBOnlyUpstreams),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		}, nil
	}

	baseHandler := newConsoleHandler(cfg.LifecycleURL, cfg.AgentURL, cfg.VSCodeWebURL, cfg.VSCodeSSHURI, cfg.VSCodeUpstream)
	var admList []string
	for _, g := range strings.Split(cfg.AdminGroups, ",") {
		if t := strings.TrimSpace(g); t != "" {
			admList = append(admList, t)
		}
	}
	authCfg := &authConfig{
		Enabled:               cfg.RequireAuth,
		SigningSecret:         []byte(cfg.AuthSecret),
		Accounts:              parseAccounts(cfg.AuthUsers),
		UsersFile:             cfg.UsersFile,
		OIDCFile:              cfg.OIDCFile,
		SAMLFile:              cfg.SAMLFile,
		SAMLService:           samlsp.NewService(),
		InternalAPIToken:      strings.TrimSpace(cfg.InternalAPIToken),
		PublicBaseURL:         strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/"),
		TrustForwardedHeaders: cfg.TrustForwardedHeaders,
		TrustedProxyCIDRs:     parseTrustedCIDRs(cfg.TrustedProxyCIDRs),
		OIDC: OIDCConfig{
			Enabled:    cfg.OIDCIssuer != "" && cfg.OIDCClientID != "",
			IssuerURL:  cfg.OIDCIssuer,
			ClientID:   cfg.OIDCClientID,
			AdminGroup: "che-admins",
		},
		AdminGroups:  admList,
		OIDCIssuer:   cfg.OIDCIssuer,
		OIDCClientID: cfg.OIDCClientID,
		LifecycleURL: cfg.LifecycleURL,
	}
	if err := authCfg.loadUsersFile(); err != nil {
		return nil, err
	}
	if err := authCfg.loadOIDCFile(); err != nil {
		return nil, err
	}
	if err := authCfg.loadSAMLFile(); err != nil {
		return nil, err
	}
	if cfg.RequireAuth && len(authCfg.Accounts) == 0 && !authCfg.getOIDC().Enabled && !authCfg.getSAML().Enabled {
		secretPath, err := authCfg.ensureBootstrapAdmin(cfg.BootstrapPassFile)
		if err != nil {
			return nil, err
		}
		log.Printf("che-console: no accounts or SSO configured; wrote generated bootstrap admin credentials to 0600 file %s", secretPath)
	}

	return &http.Server{
		Addr:              cfg.Addr,
		Handler:           authCfg.wrap(baseHandler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}, nil
}

func main() {
	cfg, err := parseConsoleFlags(os.Args[1:])
	if err != nil {
		log.Fatalf("parse flags: %v", err)
	}
	srv, err := buildConsoleServer(cfg)
	if err != nil {
		log.Fatalf("initialize che-console: %v", err)
	}
	if cfg.TLSCert == "" && cfg.TLSKey == "" && cfg.AutoTLS {
		dir := strings.TrimSpace(cfg.AutoTLSDir)
		if dir == "" && strings.TrimSpace(cfg.UsersFile) != "" {
			dir = filepath.Dir(cfg.UsersFile)
		}
		certPath, keyPath, tlsErr := ensureSelfSignedTLSCert(dir)
		if tlsErr != nil {
			log.Fatalf("auto-tls setup failed: %v", tlsErr)
		}
		cfg.TLSCert, cfg.TLSKey = certPath, keyPath
		log.Printf("che-console: auto-tls enabled (cert=%s)", certPath)
	}
	if strings.TrimSpace(cfg.LBOnlyUpstreams) != "" {
		log.Printf("che-console HA edge load-balancer %s listening on %s -> upstreams=[%s]", consoleVersion, cfg.Addr, cfg.LBOnlyUpstreams)
	} else {
		log.Printf("che-console %s listening on %s (auth=%v tls=%v trustForwarded=%v lifecycle=%s agent=%s)",
			consoleVersion, cfg.Addr, cfg.RequireAuth, cfg.TLSCert != "", cfg.TrustForwardedHeaders, cfg.LifecycleURL, cfg.AgentURL)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		log.Printf("che-console: received shutdown signal, draining active connections (10s timeout)...")
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("che-console error: %v", err)
	}
}
