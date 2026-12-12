// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
)

// runStdio implements `che-ssh-auth stdio [--lifecycle-url URL] [--relay] <workspace>`
// for zero-config OpenSSH `ProxyCommand` under `Host che.*` (matching `coder ssh --stdio`).
func runStdio(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("stdio", flag.ContinueOnError)
	fs.SetOutput(stderr)

	lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL (or CHE_LIFECYCLE_URL)")
	relayMode := fs.Bool("relay", true, "Tunnel SSH through authenticated HTTP Upgrade relay (/v1/ssh-relay/<ws>) when direct BGP PodIP is unreachable")
	autoDirect := fs.Bool("auto-direct", true, "Probe direct Calico BGP routable workspace PodIP:2222 (300ms fast-path) before falling back to HTTP Upgrade relay")
	defaultTok := strings.TrimSpace(os.Getenv("CHE_SSH_RELAY_TOKEN"))
	if defaultTok == "" {
		defaultTok = strings.TrimSpace(os.Getenv("ENTRA_ID_TOKEN"))
	}
	token := fs.String("token", defaultTok, "Optional SSH relay / Entra ID / service account bearer token")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return errors.New("workspace name required (usage: che-ssh-auth stdio --lifecycle-url URL [--relay] <che.workspace>)")
	}
	base, err := lifecycleBaseURL(*lifecycleURL)
	if err != nil {
		return err
	}
	ws := strings.TrimPrefix(strings.TrimSpace(fs.Arg(0)), "che.")
	if ws == "" {
		return errors.New("workspace name must not be empty")
	}

	var conn net.Conn
	var reader io.Reader

	// 300-user scale fast-path: if the workspace exposes a routable Calico BGP / Multus IPv4
	// (pod_ip != "" && pod_ip != "127.0.0.1") reachable from this LAN/VPN client, dial PodIP:SSHPort
	// directly at line rate (zero control-plane relay hop), falling back seamlessly to /v1/ssh-relay/<ws>.
	if *autoDirect {
		if directConn := tryDialDirectWorkspacePod(base, ws); directConn != nil {
			conn = directConn
			reader = directConn
		}
	}

	if conn == nil && *relayMode {
		c, br, err := sshrelay.DialRelay(base, ws, *token)
		if err != nil {
			return err
		}
		conn = c
		reader = br
	} else if conn == nil {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get(base + "/v1/ssh-endpoints/" + ws)
		if err != nil {
			return fmt.Errorf("resolve workspace %q endpoint: %w", ws, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("workspace %q endpoint not found (HTTP %d)", ws, resp.StatusCode)
		}
		var ep sshrelay.Endpoint
		if err := json.NewDecoder(resp.Body).Decode(&ep); err != nil {
			return err
		}
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ep.Host, ep.Port), 10*time.Second)
		if err != nil {
			return fmt.Errorf("dial workspace %s:%d: %w", ep.Host, ep.Port, err)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
		}
		conn = c
		reader = c
	}
	defer conn.Close()

	done := make(chan error, 2)
	go func() {
		buf := make([]byte, sshrelay.RelayBufferSize)
		_, err := io.CopyBuffer(conn, stdin, buf)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- err
	}()
	go func() {
		buf := make([]byte, sshrelay.RelayBufferSize)
		_, err := io.CopyBuffer(stdout, reader, buf)
		done <- err
	}()
	return <-done
}

func tryDialDirectWorkspacePod(base, ws string) net.Conn {
	client := &http.Client{Timeout: 350 * time.Millisecond}
	resp, err := client.Get(strings.TrimRight(base, "/") + "/v1/ws/" + ws)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var doc struct {
		PodIP   string `json:"pod_ip"`
		SSHPort int    `json:"ssh_port"`
		Status  string `json:"status"`
	}
	if json.NewDecoder(resp.Body).Decode(&doc) != nil {
		return nil
	}
	ip := strings.TrimSpace(doc.PodIP)
	if ip == "" || ip == "127.0.0.1" || doc.Status == "stopped" {
		return nil
	}
	port := doc.SSHPort
	if port <= 0 {
		port = 2222
	}
	c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), 300*time.Millisecond)
	if err != nil {
		return nil
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	return c
}

// renderWildcardSSHBlock generates a single Coder-style `Host che.*` ProxyCommand block
// so EVERY workspace works in VS Code Remote-SSH without per-workspace config-ssh runs.
func renderWildcardSSHBlock(exePath, lifecycleURL string, relay bool, user, identityFile, certFile, strictHostKeyChecking string) string {
	if user == "" {
		user = "ubuntu"
	}
	if strictHostKeyChecking == "" {
		strictHostKeyChecking = "accept-new"
	}
	relayFlag := "--relay=true"
	if !relay {
		relayFlag = "--relay=false"
	}
	absExe := exePath
	if p, err := filepath.Abs(exePath); err == nil {
		absExe = p
	}
	lines := []string{
		managedBeginMarker("che.*"),
		"Host che.*",
		fmt.Sprintf("  User %s", user),
		fmt.Sprintf("  IdentityFile %s", quoteSSHPath(identityFile)),
		fmt.Sprintf("  CertificateFile %s", quoteSSHPath(certFile)),
		"  IdentitiesOnly yes",
		fmt.Sprintf("  StrictHostKeyChecking %s", strictHostKeyChecking),
		"  ServerAliveInterval 30",
		fmt.Sprintf("  ProxyCommand %s stdio --lifecycle-url %s %s %%n", quoteSSHPath(absExe), lifecycleURL, relayFlag),
		managedEndMarker("che.*"),
	}
	return strings.Join(lines, "\n")
}
