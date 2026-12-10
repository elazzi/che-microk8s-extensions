// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

type forwardSpec struct {
	LocalAddr  string
	RemoteAddr string
}

func parseForwardSpec(raw string) (forwardSpec, error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	switch len(parts) {
	case 2:
		// localPort:remotePort -> 127.0.0.1:localPort -> 127.0.0.1:remotePort
		if _, err := strconv.Atoi(parts[0]); err != nil {
			return forwardSpec{}, fmt.Errorf("invalid local port in %q", raw)
		}
		if _, err := strconv.Atoi(parts[1]); err != nil {
			return forwardSpec{}, fmt.Errorf("invalid remote port in %q", raw)
		}
		return forwardSpec{
			LocalAddr:  "127.0.0.1:" + parts[0],
			RemoteAddr: "127.0.0.1:" + parts[1],
		}, nil
	case 3:
		// localPort:remoteHost:remotePort
		if _, err := strconv.Atoi(parts[0]); err != nil {
			return forwardSpec{}, fmt.Errorf("invalid local port in %q", raw)
		}
		if _, err := strconv.Atoi(parts[2]); err != nil {
			return forwardSpec{}, fmt.Errorf("invalid remote port in %q", raw)
		}
		return forwardSpec{
			LocalAddr:  "127.0.0.1:" + parts[0],
			RemoteAddr: net.JoinHostPort(parts[1], parts[2]),
		}, nil
	case 4:
		// bindAddr:localPort:remoteHost:remotePort
		return forwardSpec{
			LocalAddr:  net.JoinHostPort(parts[0], parts[1]),
			RemoteAddr: net.JoinHostPort(parts[2], parts[3]),
		}, nil
	default:
		return forwardSpec{}, fmt.Errorf("invalid -L forward spec %q (expected localPort:remotePort or localPort:remoteHost:remotePort)", raw)
	}
}

func runPortForward(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runPortForwardContext(ctx, args, stdout, stderr)
}

func runPortForwardContext(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	defaultKey, err := defaultSSHKeyPath()
	if err != nil {
		defaultKey = "che_ed25519"
	}

	fs := flag.NewFlagSet("port-forward", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		host    = fs.String("host", "", "Workspace routable IPv4 address or DNS name")
		port    = fs.Int("port", 2222, "Workspace che-agent SSH port")
		user    = fs.String("user", "dev", "SSH username inside the workspace")
		keyPath = fs.String("key", defaultKey, "Path to Ed25519 SSH private key (uses <key>-cert.pub)")
		specs   multiStringFlag
	)
	fs.Var(&specs, "L", "Port forward spec (repeatable): localPort:remotePort or localPort:remoteHost:remotePort")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*host) == "" {
		return errors.New("--host is required")
	}
	if len(specs) == 0 {
		return errors.New("at least one -L <localPort:remotePort> forward spec is required")
	}

	parsedSpecs := make([]forwardSpec, 0, len(specs))
	for _, s := range specs {
		pf, err := parseForwardSpec(s)
		if err != nil {
			return err
		}
		parsedSpecs = append(parsedSpecs, pf)
	}

	resolvedKey, err := expandHomePath(strings.TrimSpace(*keyPath))
	if err != nil {
		return err
	}
	signer, err := loadCertSigner(resolvedKey)
	if err != nil {
		return err
	}

	sshCfg := &ssh.ClientConfig{
		User:            strings.TrimSpace(*user),
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // Ephemeral pod host keys on internal routable VLAN.
		Timeout:         10 * time.Second,
	}

	target := net.JoinHostPort(strings.TrimSpace(*host), strconv.Itoa(*port))
	client, err := ssh.Dial("tcp", target, sshCfg)
	if err != nil {
		return fmt.Errorf("dial workspace SSH %s: %w", target, err)
	}
	defer client.Close()

	listeners := make([]net.Listener, 0, len(parsedSpecs))
	for _, pf := range parsedSpecs {
		ln, err := net.Listen("tcp", pf.LocalAddr)
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return fmt.Errorf("listen %s: %w", pf.LocalAddr, err)
		}
		listeners = append(listeners, ln)
		fmt.Fprintf(stdout, "Forwarding %s -> %s (via %s)\n", ln.Addr().String(), pf.RemoteAddr, target)
	}

	go func() {
		<-ctx.Done()
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()

	var wg sync.WaitGroup
	for i, ln := range listeners {
		pf := parsedSpecs[i]
		wg.Add(1)
		go func(l net.Listener, remoteAddr string) {
			defer wg.Done()
			for {
				localConn, err := l.Accept()
				if err != nil {
					return
				}
				go proxyTunnelConn(client, localConn, remoteAddr)
			}
		}(ln, pf.RemoteAddr)
	}

	<-ctx.Done()
	wg.Wait()
	return nil
}

func proxyTunnelConn(client *ssh.Client, localConn net.Conn, remoteAddr string) {
	defer localConn.Close()
	remoteConn, err := client.Dial("tcp", remoteAddr)
	if err != nil {
		return
	}
	defer remoteConn.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remoteConn, localConn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(localConn, remoteConn)
		done <- struct{}{}
	}()
	<-done
}

func loadCertSigner(privPath string) (ssh.Signer, error) {
	rawPriv, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("read private key %q: %w", privPath, err)
	}
	baseSigner, err := ssh.ParsePrivateKey(rawPriv)
	if err != nil {
		return nil, fmt.Errorf("parse private key %q: %w", privPath, err)
	}
	rawCert, err := os.ReadFile(privPath + "-cert.pub")
	if err != nil {
		return nil, fmt.Errorf("read SSH certificate %q (run 'che-ssh-auth login' first): %w", privPath+"-cert.pub", err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(rawCert)
	if err != nil {
		return nil, fmt.Errorf("parse SSH certificate: %w", err)
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("certificate file does not contain an OpenSSH certificate")
	}
	return ssh.NewCertSigner(cert, baseSigner)
}

type agentTelemetryPayload struct {
	Workspace         string `json:"workspace"`
	Namespace         string `json:"namespace"`
	Owner             string `json:"owner"`
	ActiveConnections int    `json:"active_connections"`
	LastActivity      string `json:"last_activity"`
	System            struct {
		OS            string            `json:"os"`
		Arch          string            `json:"arch"`
		NumCPU        int               `json:"num_cpu"`
		Load1m        float64           `json:"load_1m"`
		MemTotalMiB   uint64            `json:"mem_total_mib"`
		MemAvailMiB   uint64            `json:"mem_avail_mib"`
		EndpointState map[string]string `json:"endpoint_state"`
	} `json:"system"`
}

func runStat(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("stat", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		agentURL = fs.String("agent-url", strings.TrimSpace(os.Getenv("CHE_AGENT_URL")), "che-agent HTTP base URL (e.g. http://127.0.0.1:13333)")
		asJSON   = fs.Bool("json", false, "Print raw JSON telemetry")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*agentURL), "/")
	if base == "" {
		return errors.New("--agent-url (or CHE_AGENT_URL) is required")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(base + "/telemetry")
	if err != nil {
		return fmt.Errorf("query %s/telemetry: %w", base, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("che-agent returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if *asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return nil
	}

	var payload agentTelemetryPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("decode telemetry: %w", err)
	}

	fmt.Fprintf(stdout, "Workspace:    %s/%s (owner: %s)\n", payload.Namespace, payload.Workspace, payload.Owner)
	fmt.Fprintf(stdout, "Host:         %s/%s (%d CPUs, load1m=%.2f)\n", payload.System.OS, payload.System.Arch, payload.System.NumCPU, payload.System.Load1m)
	fmt.Fprintf(stdout, "Memory:       %d MiB available / %d MiB total\n", payload.System.MemAvailMiB, payload.System.MemTotalMiB)
	fmt.Fprintf(stdout, "SSH Sessions: %d active (last activity: %s)\n", payload.ActiveConnections, payload.LastActivity)
	if len(payload.System.EndpointState) > 0 {
		keys := make([]string, 0, len(payload.System.EndpointState))
		for k := range payload.System.EndpointState {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%s", k, payload.System.EndpointState[k]))
		}
		fmt.Fprintf(stdout, "Endpoints:    %s\n", strings.Join(parts, ", "))
	}
	return nil
}
