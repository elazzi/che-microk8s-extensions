// SPDX-License-Identifier: EPL-2.0

// Command che-console serves a clean-room EPL-2.0 Enterprise developer
// console SPA backed live by che-lifecycle-controller and che-agent APIs.
package main

import (
	"crypto/tls"
	"embed"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/samlsp"
)

//go:embed ui/index.html
var uiFS embed.FS

// consoleVersion is the released che-console / che-microk8s-extensions version
// surfaced in /healthz, /auth/me, the console top bar and the /login card.
const consoleVersion = "v2.0.1"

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
		mux.Handle("/api/lifecycle/", http.StripPrefix("/api/lifecycle", newHALifecycleReverseProxy(lifecycleURL)))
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

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		rep := consoleReplicaID()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Che-Console-Replica", rep)
		_, _ = io.WriteString(w, `{"status":"ok","component":"che-console","version":"`+consoleVersion+`","console_replica":"`+jsonEscapedStringBody(rep)+`"}`)
	})

	mcpPublicURL := primaryLifecycleURL(lifecycleURL) + "/mcp"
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

func main() {
	addr := flag.String("addr", envOr("CHE_CONSOLE_ADDR", "127.0.0.1:18088"), "HTTP listen address")
	lbOnlyUpstreams := flag.String("lb-only-upstreams", os.Getenv("CHE_LB_ONLY_UPSTREAMS"), "Optional comma-separated upstream URLs; when set, runs strictly as a zero-dependency L7 HTTP/SSE/WebSocket HA load balancer")
	lifecycleURL := flag.String("lifecycle-url", envOr("CHE_LIFECYCLE_URL", "http://127.0.0.1:18090"), "che-lifecycle-controller base URL (or comma-separated HA pool)")
	internalAPIToken := flag.String("internal-api-token", os.Getenv("CHE_INTERNAL_API_TOKEN"), "Shared X-Che-Internal-Token used to authenticate to che-lifecycle-controller")
	publicBaseURL := flag.String("public-base-url", os.Getenv("CHE_CONSOLE_PUBLIC_BASE_URL"), "Canonical external base URL (e.g. https://che.corp.internal) for OIDC/SAML callbacks and CSRF Origin checks")
	trustForwarded := flag.Bool("trust-forwarded-headers", strings.EqualFold(envOr("CHE_CONSOLE_TRUST_FORWARDED_HEADERS", "false"), "true"), "Trust X-Forwarded-Email and X-Forwarded-Groups only when client IP matches --trusted-proxy-cidrs")
	trustedProxyCIDRs := flag.String("trusted-proxy-cidrs", envOr("CHE_CONSOLE_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128"), "Comma-separated CIDRs of trusted ingress proxies when --trust-forwarded-headers=true")
	agentURL := flag.String("agent-url", envOr("CHE_AGENT_URL", "http://127.0.0.1:13333"), "che-agent HTTP base URL")
	vscodeWebURL := flag.String("vscode-web-url", envOr("CHE_VSCODE_WEB_URL", "/ide/"), "Browser VS Code Web URL (defaults to authenticated /ide/<workspace>/ reverse proxy)")
	vscodeUpstream := flag.String("vscode-upstream", envOr("CHE_VSCODE_UPSTREAM", "http://127.0.0.1:13100"), "Loopback OpenVSCode Server upstream protected behind /ide/<workspace>/")
	vscodeSSHURI := flag.String("vscode-ssh-uri", envOr("CHE_VSCODE_SSH_URI", "vscode://vscode-remote/ssh-remote+che.local-dev/projects"), "Native Windows VS Code Remote-SSH URI")
	tlsCert := flag.String("tls-cert", os.Getenv("CHE_CONSOLE_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
	tlsKey := flag.String("tls-key", os.Getenv("CHE_CONSOLE_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	requireAuth := flag.Bool("require-auth", envOr("CHE_CONSOLE_REQUIRE_AUTH", "true") != "false", "Require OIDC/SAML/session authentication for Console UI and APIs")
	authUsers := flag.String("auth-users", os.Getenv("CHE_CONSOLE_AUTH_USERS"), "Optional semicolon-separated email:password_or_bcrypt:group1,group2 entries")
	usersFile := flag.String("users-file", envOr("CHE_CONSOLE_USERS_FILE", ""), "Optional path to persist Admin-managed bcrypt users.json across restarts")
	bootstrapPassFile := flag.String("bootstrap-password-file", os.Getenv("CHE_CONSOLE_BOOTSTRAP_PASSWORD_FILE"), "Optional 0600 file path where a generated one-time bootstrap admin password is written when no users/SSO exist")
	oidcFile := flag.String("oidc-file", envOr("CHE_CONSOLE_OIDC_FILE", ""), "Optional path to persist AES-256-GCM encrypted Entra ID OIDC config (oidc.enc)")
	samlFile := flag.String("saml-file", envOr("CHE_CONSOLE_SAML_FILE", ""), "Optional path to persist AES-256-GCM encrypted SAML 2.0 SP config (saml.enc)")
	adminGroups := flag.String("admin-groups", envOr("CHE_CONSOLE_ADMIN_GROUPS", "che-admins"), "Comma-separated Entra ID groups granted Platform Admin panel access")
	authSecret := flag.String("auth-secret", os.Getenv("CHE_CONSOLE_AUTH_SECRET"), "HMAC secret for signing HttpOnly session cookies (persisted to 0600 .signing.key if omitted)")
	oidcIssuer := flag.String("oidc-issuer", os.Getenv("ENTRA_OIDC_ISSUER"), "Optional Azure Entra ID OIDC issuer URL")
	oidcClientID := flag.String("oidc-client-id", os.Getenv("ENTRA_CLIENT_ID"), "Optional Azure Entra ID OIDC client ID")
	flag.Parse()

	if strings.TrimSpace(*lbOnlyUpstreams) != "" {
		lbSrv := &http.Server{
			Addr:              *addr,
			Handler:           newHAPassthroughReverseProxy(*lbOnlyUpstreams),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
			TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
		}
		log.Printf("che-console HA edge load-balancer %s listening on %s -> upstreams=[%s]", consoleVersion, *addr, *lbOnlyUpstreams)
		var err error
		if *tlsCert != "" && *tlsKey != "" {
			err = lbSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			err = lbSrv.ListenAndServe()
		}
		if err != nil {
			log.Fatalf("che-console HA LB error: %v", err)
		}
		return
	}

	baseHandler := newConsoleHandler(*lifecycleURL, *agentURL, *vscodeWebURL, *vscodeSSHURI, *vscodeUpstream)
	var admList []string
	for _, g := range strings.Split(*adminGroups, ",") {
		if t := strings.TrimSpace(g); t != "" {
			admList = append(admList, t)
		}
	}
	authCfg := &authConfig{
		Enabled:               *requireAuth,
		SigningSecret:         []byte(*authSecret),
		Accounts:              parseAccounts(*authUsers),
		UsersFile:             *usersFile,
		OIDCFile:              *oidcFile,
		SAMLFile:              *samlFile,
		SAMLService:           samlsp.NewService(),
		InternalAPIToken:      strings.TrimSpace(*internalAPIToken),
		PublicBaseURL:         strings.TrimRight(strings.TrimSpace(*publicBaseURL), "/"),
		TrustForwardedHeaders: *trustForwarded,
		TrustedProxyCIDRs:     parseTrustedCIDRs(*trustedProxyCIDRs),
		OIDC: OIDCConfig{
			Enabled:    *oidcIssuer != "" && *oidcClientID != "",
			IssuerURL:  *oidcIssuer,
			ClientID:   *oidcClientID,
			AdminGroup: "che-admins",
		},
		AdminGroups:  admList,
		OIDCIssuer:   *oidcIssuer,
		OIDCClientID: *oidcClientID,
		LifecycleURL: *lifecycleURL,
	}
	if err := authCfg.loadUsersFile(); err != nil {
		log.Fatalf("load users file: %v", err)
	}
	if err := authCfg.loadOIDCFile(); err != nil {
		log.Fatalf("load oidc file: %v", err)
	}
	if err := authCfg.loadSAMLFile(); err != nil {
		log.Fatalf("load saml file: %v", err)
	}
	if *requireAuth && len(authCfg.Accounts) == 0 && !authCfg.getOIDC().Enabled && !authCfg.getSAML().Enabled {
		secretPath, err := authCfg.ensureBootstrapAdmin(*bootstrapPassFile)
		if err != nil {
			log.Fatalf("initialize bootstrap admin account: %v", err)
		}
		log.Printf("che-console: no accounts or SSO configured; wrote generated bootstrap admin credentials to 0600 file %s", secretPath)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           authCfg.wrap(baseHandler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}
	log.Printf("che-console %s listening on %s (auth=%v tls=%v trustForwarded=%v lifecycle=%s agent=%s)",
		consoleVersion, *addr, *requireAuth, *tlsCert != "", *trustForwarded, *lifecycleURL, *agentURL)
	var err error
	if *tlsCert != "" && *tlsKey != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil {
		log.Fatalf("che-console error: %v", err)
	}
}
