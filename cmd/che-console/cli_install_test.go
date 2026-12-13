// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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
