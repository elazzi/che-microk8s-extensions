// SPDX-License-Identifier: EPL-2.0

// Command che-console serves a clean-room EPL-2.0 Coder-Enterprise-style developer
// console SPA backed live by che-lifecycle-controller and che-agent APIs.
package main

import (
	"crypto/tls"
	"embed"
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
const consoleVersion = "v2.0.0"

func newConsoleHandler(lifecycleURL, agentURL, vscodeWebURL, vscodeSSHURI string, vscodeUpstream ...string) http.Handler {
	mux := http.NewServeMux()

	if u, err := url.Parse(strings.TrimRight(lifecycleURL, "/")); err == nil && u.Host != "" {
		lp := httputil.NewSingleHostReverseProxy(u)
		origDirector := lp.Director
		scimTok := strings.TrimSpace(os.Getenv("SCIM_BEARER_TOKEN"))
		lp.Director = func(req *http.Request) {
			origDirector(req)
			if scimTok != "" && strings.HasPrefix(req.URL.Path, "/scim/v2/") && req.Header.Get("Authorization") == "" {
				req.Header.Set("Authorization", "Bearer "+scimTok)
			}
		}
		mux.Handle("/api/lifecycle/", http.StripPrefix("/api/lifecycle", lp))
	}
	if u, err := url.Parse(strings.TrimRight(agentURL, "/")); err == nil && u.Host != "" {
		ap := httputil.NewSingleHostReverseProxy(u)
		mux.Handle("/api/agent/", http.StripPrefix("/api/agent", ap))
	}
	upstream := "http://127.0.0.1:13100"
	if len(vscodeUpstream) > 0 && strings.TrimSpace(vscodeUpstream[0]) != "" {
		upstream = strings.TrimSpace(vscodeUpstream[0])
	}
	ideProxy := newAuthenticatedIDEProxy(upstream, lifecycleURL)
	mux.Handle("/ide/", ideProxy)

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","component":"che-console","version":"`+consoleVersion+`"}`)
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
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
		html = strings.ReplaceAll(html, "__VSCODE_WEB_URL__", vscodeWebURL)
		html = strings.ReplaceAll(html, "__VSCODE_SSH_URI__", vscodeSSHURI)
		html = strings.ReplaceAll(html, "__MCP_PUBLIC_URL__", strings.TrimRight(lifecycleURL, "/")+"/mcp")
		html = strings.ReplaceAll(html, "__CONSOLE_VERSION__", consoleVersion)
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
	lifecycleURL := flag.String("lifecycle-url", envOr("CHE_LIFECYCLE_URL", "http://127.0.0.1:18090"), "che-lifecycle-controller base URL")
	agentURL := flag.String("agent-url", envOr("CHE_AGENT_URL", "http://127.0.0.1:13333"), "che-agent HTTP base URL")
	vscodeWebURL := flag.String("vscode-web-url", envOr("CHE_VSCODE_WEB_URL", "/ide/"), "Browser VS Code Web URL (defaults to authenticated /ide/<workspace>/ reverse proxy)")
	vscodeUpstream := flag.String("vscode-upstream", envOr("CHE_VSCODE_UPSTREAM", "http://127.0.0.1:13100"), "Loopback OpenVSCode Server upstream protected behind /ide/<workspace>/")
	vscodeSSHURI := flag.String("vscode-ssh-uri", envOr("CHE_VSCODE_SSH_URI", "vscode://vscode-remote/ssh-remote+che.local-dev/home/user/Projects/elazzi-che/local-deploy/storage/workspaces/local-dev/projects"), "Native Windows VS Code Remote-SSH URI")
	tlsCert := flag.String("tls-cert", os.Getenv("CHE_CONSOLE_TLS_CERT"), "Optional TLS 1.3 certificate PEM file")
	tlsKey := flag.String("tls-key", os.Getenv("CHE_CONSOLE_TLS_KEY"), "Optional TLS 1.3 private key PEM file")
	requireAuth := flag.Bool("require-auth", envOr("CHE_CONSOLE_REQUIRE_AUTH", "true") != "false", "Require OIDC/session authentication for Console UI and APIs")
	authUsers := flag.String("auth-users", envOr("CHE_CONSOLE_AUTH_USERS", "admin@corp.internal:AdminMicroK8s!2026:che-admins,local-devs,local-copilot;ubuntu@corp.internal:CheMicroK8s!2026:local-devs,local-copilot;guest@corp.internal:Guest!2026:guests"), "Semicolon-separated email:password:group1,group2 entries for standalone login")
	usersFile := flag.String("users-file", envOr("CHE_CONSOLE_USERS_FILE", ""), "Optional path to persist Admin-managed users.json across restarts")
	oidcFile := flag.String("oidc-file", envOr("CHE_CONSOLE_OIDC_FILE", ""), "Optional path to persist AES-256-GCM encrypted Entra ID OIDC config (oidc.enc)")
	samlFile := flag.String("saml-file", envOr("CHE_CONSOLE_SAML_FILE", ""), "Optional path to persist AES-256-GCM encrypted SAML 2.0 SP config (saml.enc)")
	adminGroups := flag.String("admin-groups", envOr("CHE_CONSOLE_ADMIN_GROUPS", "che-admins"), "Comma-separated Entra ID groups granted Platform Admin panel access")
	authSecret := flag.String("auth-secret", os.Getenv("CHE_CONSOLE_AUTH_SECRET"), "HMAC secret for signing HttpOnly session cookies (random if omitted)")
	oidcIssuer := flag.String("oidc-issuer", os.Getenv("ENTRA_OIDC_ISSUER"), "Optional Azure Entra ID OIDC issuer URL")
	oidcClientID := flag.String("oidc-client-id", os.Getenv("ENTRA_CLIENT_ID"), "Optional Azure Entra ID OIDC client ID")
	flag.Parse()

	baseHandler := newConsoleHandler(*lifecycleURL, *agentURL, *vscodeWebURL, *vscodeSSHURI, *vscodeUpstream)
	var admList []string
	for _, g := range strings.Split(*adminGroups, ",") {
		if t := strings.TrimSpace(g); t != "" {
			admList = append(admList, t)
		}
	}
	authCfg := &authConfig{
		Enabled:       *requireAuth,
		SigningSecret: []byte(*authSecret),
		Accounts:      parseAccounts(*authUsers),
		UsersFile:     *usersFile,
		OIDCFile:      *oidcFile,
		SAMLFile:      *samlFile,
		SAMLService:   samlsp.NewService(),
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

	srv := &http.Server{
		Addr:              *addr,
		Handler:           authCfg.wrap(baseHandler),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}
	log.Printf("che-console %s listening on %s (auth=%v tls=%v lifecycle=%s agent=%s)", consoleVersion, *addr, *requireAuth, *tlsCert != "", *lifecycleURL, *agentURL)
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
