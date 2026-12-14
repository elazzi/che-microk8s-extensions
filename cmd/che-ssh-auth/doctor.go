// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // ok | warn | fail
	Details string `json:"details"`
}

func runDoctor(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	home, _ := os.UserHomeDir()
	var (
		sshConfigPath string
		certPath      string
		keyPath       string
		caURL         string
		relayURL      string
		lifecycleURL  string
		jsonOut       bool
	)
	defaultCertPath := filepath.Join(home, ".ssh", "che_ed25519-cert.pub")
	fs.StringVar(&sshConfigPath, "ssh-config", filepath.Join(home, ".ssh", "config"), "Path to OpenSSH client config")
	fs.StringVar(&certPath, "cert-file", defaultCertPath, "Path to short-lived Che Ed25519 SSH certificate")
	fs.StringVar(&keyPath, "key", "", "Optional SSH private key path (derives <key>-cert.pub when --cert-file is omitted)")
	fs.StringVar(&caURL, "ca-url", os.Getenv("CHE_SSH_CA_URL"), "Optional che-ssh-ca base URL to probe /healthz")
	fs.StringVar(&relayURL, "relay-url", os.Getenv("CHE_SSH_RELAY_URL"), "Optional che-ssh-relay base URL to probe /healthz")
	fs.StringVar(&lifecycleURL, "lifecycle-url", "", "Alias for --relay-url")
	fs.BoolVar(&jsonOut, "json", false, "Emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	certExplicit := false
	relayExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "cert-file":
			certExplicit = true
		case "relay-url":
			relayExplicit = true
		}
	})
	if !certExplicit && strings.TrimSpace(keyPath) != "" {
		certPath = strings.TrimSpace(keyPath) + "-cert.pub"
	}
	if !relayExplicit && strings.TrimSpace(relayURL) == "" && strings.TrimSpace(lifecycleURL) != "" {
		relayURL = strings.TrimSpace(lifecycleURL)
	}

	var checks []doctorCheck
	// 1. OpenSSH config check
	if raw, err := os.ReadFile(sshConfigPath); err != nil {
		checks = append(checks, doctorCheck{Name: "ssh_config", Status: "warn", Details: fmt.Sprintf("%s not readable (%v) — run 'che-ssh-auth config-ssh'", sshConfigPath, err)})
	} else if strings.Contains(string(raw), "Host che.") || strings.Contains(string(raw), "Host che.*") {
		checks = append(checks, doctorCheck{Name: "ssh_config", Status: "ok", Details: fmt.Sprintf("Host che.* configured in %s", sshConfigPath)})
	} else {
		checks = append(checks, doctorCheck{Name: "ssh_config", Status: "warn", Details: fmt.Sprintf("Host che.* missing in %s — run 'che-ssh-auth config-ssh'", sshConfigPath)})
	}

	// 2. Short-lived Ed25519 SSH certificate check
	if raw, err := os.ReadFile(certPath); err != nil {
		checks = append(checks, doctorCheck{Name: "ssh_cert", Status: "warn", Details: fmt.Sprintf("no certificate at %s — run 'che-ssh-auth login'", certPath)})
	} else if pk, _, _, _, perr := ssh.ParseAuthorizedKey(raw); perr != nil {
		checks = append(checks, doctorCheck{Name: "ssh_cert", Status: "fail", Details: fmt.Sprintf("invalid certificate %s: %v", certPath, perr)})
	} else if cert, ok := pk.(*ssh.Certificate); ok {
		exp := time.Unix(int64(cert.ValidBefore), 0)
		rem := time.Until(exp)
		if rem <= 0 {
			checks = append(checks, doctorCheck{Name: "ssh_cert", Status: "fail", Details: fmt.Sprintf("certificate expired %s ago — run 'che-ssh-auth login'", (-rem).Round(time.Second))})
		} else {
			checks = append(checks, doctorCheck{Name: "ssh_cert", Status: "ok", Details: fmt.Sprintf("valid for %s (principals=%v)", rem.Round(time.Second), cert.ValidPrincipals)})
		}
	} else {
		checks = append(checks, doctorCheck{Name: "ssh_cert", Status: "fail", Details: "file is a plain public key, not an OpenSSH certificate"})
	}

	// 3. Probe CA & Relay /healthz endpoints when configured
	client := &http.Client{Timeout: 4 * time.Second}
	probe := func(name, base string) {
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if base == "" {
			return
		}
		t0 := time.Now()
		resp, err := client.Get(base + "/healthz")
		rtt := time.Since(t0).Round(time.Millisecond)
		if err != nil {
			checks = append(checks, doctorCheck{Name: name, Status: "fail", Details: fmt.Sprintf("%s unreachable: %v", base, err)})
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			checks = append(checks, doctorCheck{Name: name, Status: "ok", Details: fmt.Sprintf("%s/healthz HTTP 200 (%s)", base, rtt)})
		} else {
			checks = append(checks, doctorCheck{Name: name, Status: "fail", Details: fmt.Sprintf("%s/healthz HTTP %d (%s)", base, resp.StatusCode, rtt)})
		}
	}
	probe("ssh_ca", caURL)
	probe("ssh_relay", relayURL)

	hasFail := false
	for _, c := range checks {
		if c.Status == "fail" {
			hasFail = true
		}
	}
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"ok": !hasFail, "checks": checks})
	} else {
		for _, c := range checks {
			fmt.Fprintf(stdout, "[%-4s] %-12s %s\n", strings.ToUpper(c.Status), c.Name, c.Details)
		}
	}
	if hasFail {
		return fmt.Errorf("doctor detected one or more failing checks")
	}
	return nil
}
