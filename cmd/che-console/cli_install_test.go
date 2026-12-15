// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

func TestCLIInstallHandler_ScriptsChecksumsAndDownloads(t *testing.T) {
	dir := t.TempDir()
	binContent := []byte("#!/bin/sh\necho che-ssh-auth-stub\n")
	if err := os.WriteFile(filepath.Join(dir, "che-ssh-auth-linux-amd64"), binContent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "che-ssh-auth"), binContent, 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-allowlisted file must never be served or checksummed.
	if err := os.WriteFile(filepath.Join(dir, "secrets.env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	h := newCLIInstallHandler(dir, "", "", "")

	// 1. GET /cli/install.sh
	req := httptest.NewRequest(http.MethodGet, "http://10.50.10.35:18088/cli/install.sh", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("install.sh status = %d, want 200", rec.Code)
	}
	shBody := rec.Body.String()
	for _, want := range []string{
		`CONSOLE_URL="http://10.50.10.35:18088"`,
		`RELAY_URL="http://10.50.10.35:18092"`,
		`CA_URL="http://10.50.10.35:18080"`,
		`SHA256SUMS`,
		`Host che.*`,
		`ProxyCommand ${WRAPPER} %n`,
	} {
		if !strings.Contains(shBody, want) {
			t.Fatalf("install.sh missing %q", want)
		}
	}
	// Validate generated POSIX shell syntax with sh -n when available.
	if shPath, err := exec.LookPath("sh"); err == nil {
		cmd := exec.Command(shPath, "-n")
		cmd.Stdin = strings.NewReader(shBody)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("install.sh failed sh -n: %v\n%s", err, out)
		}
	}

	// 2. GET /cli/install.ps1 with explicit public URLs
	hCustom := newCLIInstallHandler(dir, "https://che.corp.internal", "https://relay.corp.internal", "https://ca.corp.internal")
	rec = httptest.NewRecorder()
	hCustom.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://che.corp.internal/cli/install.ps1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("install.ps1 status = %d, want 200", rec.Code)
	}
	psBody := rec.Body.String()
	for _, want := range []string{
		`$ConsoleUrl = "https://che.corp.internal"`,
		`$RelayUrl   = "https://relay.corp.internal"`,
		`$CaUrl      = "https://ca.corp.internal"`,
		`Get-FileHash -Algorithm SHA256`,
		`Host che.*`,
	} {
		if !strings.Contains(psBody, want) {
			t.Fatalf("install.ps1 missing %q", want)
		}
	}

	// 3. GET /cli/SHA256SUMS
	sum := sha256.Sum256(binContent)
	wantHex := hex.EncodeToString(sum[:])
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://10.50.10.35:18088/cli/SHA256SUMS", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("SHA256SUMS status = %d, want 200", rec.Code)
	}
	sumsBody := rec.Body.String()
	if !strings.Contains(sumsBody, wantHex+"  che-ssh-auth-linux-amd64\n") {
		t.Fatalf("SHA256SUMS missing expected entry:\n%s", sumsBody)
	}
	if strings.Contains(sumsBody, "secrets.env") {
		t.Fatalf("SHA256SUMS leaked non-allowlisted file")
	}

	// 4. GET allowlisted binary
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://10.50.10.35:18088/cli/che-ssh-auth-linux-amd64", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != string(binContent) {
		t.Fatalf("binary download failed: code=%d len=%d", rec.Code, rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Disposition"); !strings.Contains(got, "che-ssh-auth-linux-amd64") {
		t.Fatalf("Content-Disposition = %q", got)
	}

	// 5. Reject non-allowlisted files, path traversal, and non-GET methods
	for _, badPath := range []string{
		"/cli/secrets.env",
		"/cli/../secrets.env",
		"/cli/che-ssh-auth-darwin-arm64", // allowlisted name, not present on disk
		"/cli/unknown",
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://10.50.10.35:18088"+badPath, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", badPath, rec.Code)
		}
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://10.50.10.35:18088/cli/install.sh", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /cli/install.sh = %d, want 405", rec.Code)
	}
}

func TestAuthMiddleware_AllowsPublicReadOnlyCLIInstall(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "che-ssh-auth"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHE_CLI_BIN_DIR", dir)

	a := &authConfig{Enabled: true}
	base := newConsoleHandler("http://127.0.0.1:18090", "http://127.0.0.1:13333", "/ide/", "vscode://...")
	wrapped := a.wrap(base)

	// Unauthenticated GET /cli/install.sh must succeed (200) for curl | sh onboarding.
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://10.50.10.35:18088/cli/install.sh", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unauthenticated GET /cli/install.sh = %d, want 200", rec.Code)
	}

	// Unauthenticated POST /cli/install.sh must NOT bypass auth middleware.
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://10.50.10.35:18088/cli/install.sh", nil))
	if rec.Code == http.StatusOK {
		t.Fatalf("unauthenticated POST /cli/install.sh unexpectedly succeeded")
	}
}

func TestPowerShellSSHFixAndBootstrapExchange(t *testing.T) {
	ca, err := sshca.NewCA(sshca.CAConfig{AutoGenerate: true, ExtraPrincipals: []string{"che", "dev"}})
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	verifier, _ := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:     "https://login.example/v2.0",
		Audience:   "app",
		StaticKeys: map[string]*rsa.PublicKey{"k1": &rsaKey.PublicKey},
	})
	caSrv, err := sshca.NewServer(sshca.ServerConfig{
		CA:               ca,
		Verifier:         verifier,
		InternalAPIToken: "test-internal-tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	tsCA := httptest.NewServer(caSrv)
	defer tsCA.Close()

	t.Setenv("CHE_SSH_CA_INTERNAL_URL", tsCA.URL)
	t.Setenv("CHE_SSH_RELAY_TOKEN", "relay-secret-xyz")

	a := &authConfig{
		Enabled:          true,
		SigningSecret:    bytes.Repeat([]byte{0x42}, 32),
		InternalAPIToken: "test-internal-tok",
	}
	base := newConsoleHandler("http://127.0.0.1:18090", "http://127.0.0.1:13333", "/ide/", "vscode://...")
	wrapped := a.wrap(base)

	// 1. Unauthenticated POST /api/ssh/powershell-fix must fail closed (401).
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://18.201.235.224:18088/api/ssh/powershell-fix", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth POST /api/ssh/powershell-fix = %d, want 401", rec.Code)
	}

	// 2. Cross-site CSRF POST /api/ssh/powershell-fix must fail closed (403).
	sessCookie := &http.Cookie{
		Name:  sessionCookieName,
		Value: a.signSession(sessionUser{Email: "dev@corp.internal", Role: "developer", Groups: []string{"local-devs"}, Exp: 9999999999}),
	}
	csrfReq := httptest.NewRequest(http.MethodPost, "http://18.201.235.224:18088/api/ssh/powershell-fix", nil)
	csrfReq.AddCookie(sessCookie)
	csrfReq.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, csrfReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST /api/ssh/powershell-fix = %d, want 403", rec.Code)
	}

	// 3. Authenticated POST /api/ssh/powershell-fix returns repaired PS1 script + 15m ticket.
	okReq := httptest.NewRequest(http.MethodPost, "http://18.201.235.224:18088/api/ssh/powershell-fix", nil)
	okReq.AddCookie(sessCookie)
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, okReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated POST /api/ssh/powershell-fix = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var fixResp struct {
		Ticket   string `json:"ticket"`
		Filename string `json:"filename"`
		Script   string `json:"script"`
		OneWin   string `json:"one_liner_win"`
		OneUnix  string `json:"one_liner_unix"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&fixResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fixResp.Ticket, "che_bt_") || fixResp.Filename != "che-fix-ssh.ps1" {
		t.Fatalf("unexpected fix response metadata: %+v", fixResp)
	}
	for _, want := range []string{
		"UTF8Encoding $false",
		`UserKnownHostsFile "$CheHostsDirPosix/%h"`,
		"(OI)(CI)(F)",
		"Repair-SshFileWritable",
		"Invoke-IcaclsQuiet",
		`-ArgumentList "-t ed25519 -q -N $Q$Q -f $Q$KeyPath$Q"`,
		"doctor --relay-url $RelayUrl --ca-url $CaUrl --cert-file $CertPath --ssh-config $SshConfig",
		"remote.SSH.useLocalServer",
		"remote.SSH.remotePlatform",
		`"che.*"`,
		"/api/ssh/bootstrap-exchange",
		fixResp.Ticket,
	} {
		if !strings.Contains(fixResp.Script, want) {
			t.Fatalf("che-fix-ssh.ps1 missing %q", want)
		}
	}
	if strings.Contains(fixResp.Script, "UserKnownHostsFile none") {
		t.Fatalf("che-fix-ssh.ps1 must NEVER set UserKnownHostsFile none (breaks StrictHostKeyChecking=no with Host key verification failed)")
	}
	if strings.Contains(fixResp.Script, "doctor --lifecycle-url") {
		t.Fatalf("che-fix-ssh.ps1 must not invoke doctor with invalid --lifecycle-url flag")
	}
	if strings.Contains(fixResp.Script, "Lock-SshPrivateFile -TargetPath $SshDir") {
		t.Fatalf("che-fix-ssh.ps1 must not strip inheritance on $SshDir without (OI)(CI)(F)")
	}

	// 4. Exchange the ticket + client SSH public key cleanly without cookies.
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSSHPub, _ := ssh.NewPublicKey(userPub)
	exBody, _ := json.Marshal(map[string]string{
		"ticket":     fixResp.Ticket,
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub))),
	})
	exReq := httptest.NewRequest(http.MethodPost, "http://18.201.235.224:18088/api/ssh/bootstrap-exchange", bytes.NewReader(exBody))
	exReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, exReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/ssh/bootstrap-exchange = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	var exOut struct {
		Email       string   `json:"email"`
		Certificate string   `json:"certificate"`
		CAPub       string   `json:"ca_public_key"`
		Principals  []string `json:"principals"`
		RelayToken  string   `json:"relay_token"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&exOut); err != nil {
		t.Fatal(err)
	}
	if exOut.Email != "dev@corp.internal" || exOut.RelayToken != "relay-secret-xyz" || !strings.HasPrefix(exOut.CAPub, "ssh-ed25519 ") {
		t.Fatalf("unexpected exchange output: %+v", exOut)
	}
	parsedCertKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(exOut.Certificate))
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	cert, ok := parsedCertKey.(*ssh.Certificate)
	if !ok || len(cert.ValidPrincipals) == 0 || cert.ValidPrincipals[0] != "dev@corp.internal" {
		t.Fatalf("unexpected SSH certificate: %#v", parsedCertKey)
	}

	// 5. Tampered ticket must fail closed (401).
	badBody, _ := json.Marshal(map[string]string{
		"ticket":     fixResp.Ticket + "0",
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub))),
	})
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://18.201.235.224:18088/api/ssh/bootstrap-exchange", bytes.NewReader(badBody)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered ticket exchange = %d, want 401", rec.Code)
	}
}
