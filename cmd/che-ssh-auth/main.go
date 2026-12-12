// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "che-ssh-auth: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return errors.New("subcommand required (login, config-ssh, uri)")
	}

	switch args[0] {
	case "login":
		return runLogin(args[1:], stdout, stderr)
	case "config-ssh":
		return runConfigSSH(args[1:], stdout)
	case "uri":
		return runURI(args[1:], stdout)
	case "port-forward":
		return runPortForward(args[1:], stdout, stderr)
	case "stat":
		return runStat(args[1:], stdout, stderr)
	case "list":
		return runList(args[1:], stdout, stderr)
	case "templates":
		return runTemplates(args[1:], stdout, stderr)
	case "shares":
		return runShares(args[1:], stdout, stderr)
	case "logs":
		return runLogs(args[1:], stdout, stderr)
	case "quotas":
		return runQuotas(args[1:], stdout, stderr)
	case "notify":
		return runNotify(args[1:], stdout, stderr)
	case "insights":
		return runInsights(args[1:], stdout, stderr)
	case "stdio":
		return runStdio(args[1:], os.Stdin, stdout, stderr)
	case "ssh":
		return runSSH(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: che-ssh-auth <subcommand> [flags]

Subcommands:
  login         Authenticate with Azure Entra ID and fetch a short-lived OpenSSH user certificate from che-ssh-ca
  config-ssh    Write an idempotent managed Host block into ~/.ssh/config for Native Windows/Linux VS Code Remote-SSH
  uri           Print a vscode://vscode-remote/ssh-remote+che.<workspace><folder> URI
  ssh           Open an interactive/exec OpenSSH session to che.<workspace> using your Entra certificate
  port-forward  Forward one or more local TCP ports to a workspace over Entra-cert SSH (-L local:remoteHost:remotePort)
  stat          Display live workspace CPU, load, memory, port health, and startup script status from che-agent
  list          List tracked workspaces and their autostop/deadline state from che-lifecycle-controller
  templates     Manage immutable DevWorkspace templates and presets (list, push, promote)
  shares        Manage workspace port/app shares with Entra ID ACLs (list, create, delete)
  quotas        Manage per-Entra-group workspace/CPU/RAM/PowerStore storage quotas (list, set)
  notify        Test and inspect lifecycle/security notifications (test)
  insights      Display deployment usage, Copilot Enterprise utilization, and PowerStore prebuild insights
  logs          Fetch workspace build and startup-script logs from che-lifecycle-controller`)
}

type signRequest struct {
	PublicKey  string `json:"public_key"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

type signResponse struct {
	Certificate string            `json:"certificate"`
	KeyID       string            `json:"key_id"`
	Serial      uint64            `json:"serial"`
	Principals  []string          `json:"principals"`
	ValidAfter  time.Time         `json:"valid_after"`
	ValidBefore time.Time         `json:"valid_before"`
	Extensions  map[string]string `json:"extensions,omitempty"`
	Error       string            `json:"error,omitempty"`
}

func runLogin(args []string, stdout, stderr io.Writer) error {
	defaultKey, err := defaultSSHKeyPath()
	if err != nil {
		defaultKey = "che_ed25519"
	}

	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		caURL          = fs.String("ca-url", strings.TrimSpace(os.Getenv("CHE_SSH_CA_URL")), "che-ssh-ca base URL (e.g. https://che.corp/ssh-ca)")
		token          = fs.String("token", "", "Azure Entra ID OIDC JWT (id_token)")
		tokenEnv       = fs.String("token-env", "ENTRA_ID_TOKEN", "Environment variable containing the Entra ID JWT when --token is empty")
		entraTenant    = fs.String("entra-tenant", strings.TrimSpace(os.Getenv("ENTRA_TENANT_ID")), "Azure Entra ID tenant ID for OAuth2 device-code login")
		entraClientID  = fs.String("entra-client-id", strings.TrimSpace(os.Getenv("ENTRA_CLIENT_ID")), "Azure Entra ID application (client) ID for device-code login")
		entraScope     = fs.String("entra-scope", "openid profile email", "OAuth2 scopes requested during device-code login")
		keyPath        = fs.String("key", defaultKey, "Path to Ed25519 SSH private key (generated if missing)")
		ttlSeconds     = fs.Int64("ttl", 0, "Optional requested certificate lifetime in seconds")
		insecureSkipTL = fs.Bool("insecure-skip-verify", false, "Skip TLS certificate verification when contacting che-ssh-ca")
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	baseCAURL := strings.TrimRight(strings.TrimSpace(*caURL), "/")
	if baseCAURL == "" {
		return errors.New("--ca-url (or CHE_SSH_CA_URL) is required")
	}

	httpClient := &http.Client{Timeout: 30 * time.Second}
	if *insecureSkipTL {
		httpClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // Explicit user opt-in for lab clusters.
		}
	}

	jwtToken := strings.TrimSpace(*token)
	if jwtToken == "" && strings.TrimSpace(*tokenEnv) != "" {
		jwtToken = strings.TrimSpace(os.Getenv(strings.TrimSpace(*tokenEnv)))
	}
	if jwtToken == "" {
		if strings.TrimSpace(*entraTenant) != "" && strings.TrimSpace(*entraClientID) != "" {
			var err error
			jwtToken, err = acquireEntraDeviceCodeToken(
				context.Background(),
				httpClient,
				strings.TrimSpace(*entraTenant),
				strings.TrimSpace(*entraClientID),
				strings.TrimSpace(*entraScope),
				stdout,
			)
			if err != nil {
				return fmt.Errorf("Entra ID device-code login failed: %w", err)
			}
		} else {
			return errors.New("provide --token, set --token-env (ENTRA_ID_TOKEN), or pass --entra-tenant and --entra-client-id for device-code login")
		}
	}

	resolvedKeyPath, err := expandHomePath(strings.TrimSpace(*keyPath))
	if err != nil {
		return err
	}

	pubKeyLine, err := ensureEd25519Keypair(resolvedKeyPath)
	if err != nil {
		return err
	}

	signRes, err := requestSignedCert(context.Background(), httpClient, baseCAURL, jwtToken, pubKeyLine, *ttlSeconds)
	if err != nil {
		return err
	}

	certPath := resolvedKeyPath + "-cert.pub"
	if err := writePrivateFile(certPath, []byte(strings.TrimSpace(signRes.Certificate)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write certificate %q: %w", certPath, err)
	}

	fmt.Fprintf(stdout, "SSH certificate issued\n")
	fmt.Fprintf(stdout, "  Key ID:      %s\n", signRes.KeyID)
	fmt.Fprintf(stdout, "  Principals:  %s\n", strings.Join(signRes.Principals, ", "))
	fmt.Fprintf(stdout, "  Valid Until: %s\n", signRes.ValidBefore.UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "  Identity:    %s\n", resolvedKeyPath)
	fmt.Fprintf(stdout, "  Certificate: %s\n", certPath)
	return nil
}

func runConfigSSH(args []string, stdout io.Writer) error {
	defaultKey, err := defaultSSHKeyPath()
	if err != nil {
		defaultKey = "che_ed25519"
	}
	defaultCfg, err := defaultSSHConfigPath()
	if err != nil {
		defaultCfg = "config"
	}

	fs := flag.NewFlagSet("config-ssh", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		workspace    = fs.String("workspace", "", "DevWorkspace name (used for Host alias che.<workspace>, omitted when --wildcard is set)")
		wildcard     = fs.Bool("wildcard", false, "Write a single Coder-style Host che.* ProxyCommand block for zero-config access to all workspaces")
		lifecycleURL = fs.String("lifecycle-url", strings.TrimSpace(os.Getenv("CHE_LIFECYCLE_URL")), "che-lifecycle-controller base URL (required with --wildcard)")
		relayMode    = fs.Bool("relay", true, "With --wildcard, tunnel SSH through authenticated HTTP Upgrade relay (/v1/ssh-relay/<ws>)")
		host         = fs.String("host", "", "Workspace routable IPv4 address or DNS name")
		port         = fs.Int("port", 2222, "Workspace che-agent SSH port")
		user         = fs.String("user", "dev", "SSH username inside the workspace")
		keyPath      = fs.String("key", defaultKey, "Path to Ed25519 SSH identity file")
		sshCfgPath   = fs.String("ssh-config", defaultCfg, "Path to OpenSSH config file")
		strictHostKC = fs.String("strict-host-key-checking", "accept-new", "Value for StrictHostKeyChecking")
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	resolvedKey, err := expandHomePath(strings.TrimSpace(*keyPath))
	if err != nil {
		return err
	}
	resolvedCfg, err := expandHomePath(strings.TrimSpace(*sshCfgPath))
	if err != nil {
		return err
	}

	if *wildcard {
		baseURL := strings.TrimRight(strings.TrimSpace(*lifecycleURL), "/")
		if baseURL == "" {
			return errors.New("--lifecycle-url (or CHE_LIFECYCLE_URL) is required with --wildcard")
		}
		exePath, err := os.Executable()
		if err != nil {
			exePath = "che-ssh-auth"
		}
		block := renderWildcardSSHBlock(exePath, baseURL, *relayMode, strings.TrimSpace(*user), resolvedKey, resolvedKey+"-cert.pub", strings.TrimSpace(*strictHostKC))
		if err := upsertManagedBlock(resolvedCfg, "che.*", block); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Updated %s with wildcard Host che.* (ProxyCommand stdio -> %s, relay=%v)\n", resolvedCfg, baseURL, *relayMode)
		return nil
	}

	ws := strings.TrimSpace(*workspace)
	h := strings.TrimSpace(*host)
	if ws == "" {
		return errors.New("--workspace is required (or pass --wildcard)")
	}
	if h == "" {
		return errors.New("--host is required")
	}
	if *port <= 0 || *port > 65535 {
		return fmt.Errorf("invalid --port %d", *port)
	}
	if strings.ContainsAny(ws, " \t\r\n") {
		return fmt.Errorf("invalid --workspace %q: must not contain whitespace", ws)
	}
	if strings.ContainsAny(h, " \t\r\n") {
		return fmt.Errorf("invalid --host %q: must not contain whitespace", h)
	}

	hostAlias := "che." + ws
	certPath := resolvedKey + "-cert.pub"
	block := renderManagedSSHBlock(hostAlias, h, *port, strings.TrimSpace(*user), resolvedKey, certPath, strings.TrimSpace(*strictHostKC))

	if err := upsertManagedBlock(resolvedCfg, hostAlias, block); err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Updated %s with Host %s (%s:%d)\n", resolvedCfg, hostAlias, h, *port)
	return nil
}

func runURI(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("uri", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		workspace = fs.String("workspace", "", "DevWorkspace name")
		host      = fs.String("host", "", "Optional workspace IPv4 or DNS host")
		port      = fs.Int("port", 2222, "Optional workspace SSH port")
		folder    = fs.String("folder", "/projects", "Remote folder path inside the workspace")
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		return errors.New("--workspace is required")
	}
	_ = host
	_ = port

	uri := buildVSCodeRemoteURI(ws, *folder)
	fmt.Fprintln(stdout, uri)
	return nil
}

func buildVSCodeRemoteURI(workspace, folder string) string {
	ws := strings.TrimSpace(workspace)
	f := strings.TrimSpace(folder)
	if f == "" {
		f = "/projects"
	}
	if !strings.HasPrefix(f, "/") {
		f = "/" + f
	}
	return fmt.Sprintf("vscode://vscode-remote/ssh-remote+che.%s%s", ws, f)
}

func renderManagedSSHBlock(hostAlias, hostName string, port int, user, identityFile, certFile, strictHostKeyChecking string) string {
	if user == "" {
		user = "dev"
	}
	if strictHostKeyChecking == "" {
		strictHostKeyChecking = "accept-new"
	}
	beginMarker := managedBeginMarker(hostAlias)
	endMarker := managedEndMarker(hostAlias)

	lines := []string{
		beginMarker,
		fmt.Sprintf("Host %s", hostAlias),
		fmt.Sprintf("  HostName %s", hostName),
		fmt.Sprintf("  Port %d", port),
		fmt.Sprintf("  User %s", user),
		fmt.Sprintf("  IdentityFile %s", quoteSSHPath(identityFile)),
		fmt.Sprintf("  CertificateFile %s", quoteSSHPath(certFile)),
		"  IdentitiesOnly yes",
		fmt.Sprintf("  StrictHostKeyChecking %s", strictHostKeyChecking),
		"  ServerAliveInterval 30",
		endMarker,
	}
	return strings.Join(lines, "\n")
}

func managedBeginMarker(hostAlias string) string {
	return "# BEGIN CHE-SSH-AUTH MANAGED BLOCK: " + hostAlias
}

func managedEndMarker(hostAlias string) string {
	return "# END CHE-SSH-AUTH MANAGED BLOCK: " + hostAlias
}

func quoteSSHPath(p string) string {
	// OpenSSH on Windows accepts forward slashes or double-quoted Windows paths.
	if strings.ContainsAny(p, " \t") {
		return `"` + p + `"`
	}
	return p
}

func upsertManagedBlock(configPath, hostAlias, block string) error {
	if dir := filepath.Dir(configPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create ssh config directory %q: %w", dir, err)
		}
	}

	existing := ""
	raw, err := os.ReadFile(configPath)
	if err == nil {
		existing = strings.ReplaceAll(string(raw), "\r\n", "\n")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read ssh config %q: %w", configPath, err)
	}

	updated := replaceOrAppendBlock(existing, managedBeginMarker(hostAlias), managedEndMarker(hostAlias), block)
	return writePrivateFile(configPath, []byte(updated), 0o600)
}

func replaceOrAppendBlock(content, beginMarker, endMarker, block string) string {
	lines := strings.Split(content, "\n")
	beginIdx := -1
	endIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == beginMarker && beginIdx == -1 {
			beginIdx = i
			continue
		}
		if trimmed == endMarker && beginIdx != -1 {
			endIdx = i
			break
		}
	}

	if beginIdx != -1 && endIdx != -1 {
		blockLines := strings.Split(block, "\n")
		out := make([]string, 0, len(lines)-(endIdx-beginIdx+1)+len(blockLines))
		out = append(out, lines[:beginIdx]...)
		out = append(out, blockLines...)
		out = append(out, lines[endIdx+1:]...)
		result := strings.Join(out, "\n")
		if !strings.HasSuffix(result, "\n") {
			result += "\n"
		}
		return result
	}

	trimmed := strings.TrimRight(content, "\n")
	if trimmed == "" {
		return block + "\n"
	}
	return trimmed + "\n\n" + block + "\n"
}

func ensureEd25519Keypair(privPath string) (string, error) {
	pubPath := privPath + ".pub"

	if rawPriv, err := os.ReadFile(privPath); err == nil {
		if rawPub, pubErr := os.ReadFile(pubPath); pubErr == nil {
			line := strings.TrimSpace(string(rawPub))
			if line != "" {
				return line, nil
			}
		}
		signer, parseErr := ssh.ParsePrivateKey(rawPriv)
		if parseErr != nil {
			return "", fmt.Errorf("parse existing SSH private key %q: %w", privPath, parseErr)
		}
		pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		_ = os.WriteFile(pubPath, []byte(pubLine+"\n"), 0o644)
		return pubLine, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read SSH private key %q: %w", privPath, err)
	}

	if dir := filepath.Dir(privPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", fmt.Errorf("create SSH directory %q: %w", dir, err)
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate Ed25519 keypair: %w", err)
	}

	pemBlock, err := ssh.MarshalPrivateKey(priv, "che-ssh-auth")
	if err != nil {
		return "", fmt.Errorf("marshal OpenSSH private key: %w", err)
	}
	if err := writePrivateFile(privPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		return "", fmt.Errorf("write private key %q: %w", privPath, err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("convert Ed25519 public key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if err := os.WriteFile(pubPath, []byte(pubLine+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("write public key %q: %w", pubPath, err)
	}
	return pubLine, nil
}

func requestSignedCert(
	ctx context.Context,
	client *http.Client,
	caBaseURL, jwtToken, pubKeyLine string,
	ttlSeconds int64,
) (*signResponse, error) {
	body, err := json.Marshal(signRequest{
		PublicKey:  pubKeyLine,
		TTLSeconds: ttlSeconds,
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, caBaseURL+"/v1/sign", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+jwtToken)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call che-ssh-ca /v1/sign: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return nil, fmt.Errorf("read che-ssh-ca response: %w", err)
	}

	var parsed signResponse
	_ = json.Unmarshal(respBody, &parsed)

	if resp.StatusCode != http.StatusOK {
		if parsed.Error != "" {
			return nil, fmt.Errorf("che-ssh-ca rejected request (HTTP %d): %s", resp.StatusCode, parsed.Error)
		}
		return nil, fmt.Errorf("che-ssh-ca rejected request (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if strings.TrimSpace(parsed.Certificate) == "" {
		return nil, errors.New("che-ssh-ca returned empty certificate")
	}
	return &parsed, nil
}

type deviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
	Message         string `json:"message"`
	Error           string `json:"error"`
	ErrorDesc       string `json:"error_description"`
}

type deviceTokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

func acquireEntraDeviceCodeToken(
	ctx context.Context,
	client *http.Client,
	tenantID, clientID, scope string,
	out io.Writer,
) (string, error) {
	authBase := strings.TrimRight(strings.TrimSpace(os.Getenv("ENTRA_AUTH_BASE_URL")), "/")
	if authBase == "" {
		authBase = "https://login.microsoftonline.com"
	}
	dcEndpoint := fmt.Sprintf("%s/%s/oauth2/v2.0/devicecode", authBase, url.PathEscape(tenantID))
	tokenEndpoint := fmt.Sprintf("%s/%s/oauth2/v2.0/token", authBase, url.PathEscape(tenantID))

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", scope)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dcEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}
	var dc deviceCodeResponse
	if err := json.Unmarshal(raw, &dc); err != nil {
		return "", fmt.Errorf("decode device-code response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || dc.DeviceCode == "" {
		return "", fmt.Errorf("device-code request failed (%s): %s", dc.Error, dc.ErrorDesc)
	}

	if dc.Message != "" {
		fmt.Fprintln(out, dc.Message)
	} else {
		fmt.Fprintf(out, "To sign in, visit %s and enter code %s\n", dc.VerificationURI, dc.UserCode)
	}

	pollInterval := time.Duration(dc.Interval) * time.Second
	if pollInterval < time.Second {
		pollInterval = 5 * time.Second
	}
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	if dc.ExpiresIn <= 0 {
		deadline = time.Now().Add(10 * time.Minute)
	}

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(pollInterval):
		}

		pollForm := url.Values{}
		pollForm.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
		pollForm.Set("client_id", clientID)
		pollForm.Set("device_code", dc.DeviceCode)

		tReq, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(pollForm.Encode()))
		if err != nil {
			return "", err
		}
		tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		tResp, err := client.Do(tReq)
		if err != nil {
			return "", err
		}
		tRaw, readErr := io.ReadAll(io.LimitReader(tResp.Body, 64<<10))
		_ = tResp.Body.Close()
		if readErr != nil {
			return "", readErr
		}

		var tok deviceTokenResponse
		if err := json.Unmarshal(tRaw, &tok); err != nil {
			return "", fmt.Errorf("decode token response: %w", err)
		}

		if tResp.StatusCode == http.StatusOK {
			if tok.IDToken != "" {
				return tok.IDToken, nil
			}
			if tok.AccessToken != "" {
				return tok.AccessToken, nil
			}
			return "", errors.New("token response contained neither id_token nor access_token")
		}

		switch tok.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			pollInterval += 5 * time.Second
			continue
		default:
			return "", fmt.Errorf("Entra ID token poll failed (%s): %s", tok.Error, tok.ErrorDesc)
		}
	}

	return "", errors.New("device-code authentication timed out")
}

func defaultSSHKeyPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "che_ed25519"), nil
}

func defaultSSHConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "config"), nil
}

func expandHomePath(p string) (string, error) {
	if p == "" {
		return "", errors.New("path must not be empty")
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func writePrivateFile(path string, data []byte, perm os.FileMode) error {
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	_ = os.Chmod(path, perm)
	return nil
}
