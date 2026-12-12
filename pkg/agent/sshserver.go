// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultSSHListenAddr    = "0.0.0.0:2222"
	defaultDialTimeout      = 10 * time.Second
	defaultHandshakeTimeout = 15 * time.Second
)

var (
	agentIMDSv4Prefix = netip.MustParsePrefix("169.254.0.0/16")
	agentIMDSv6Prefix = netip.MustParsePrefix("fd00:ec2::254/128")
)

// SSHServerConfig configures the embedded RFC 4251-4254 OpenSSH server in che-agent.
type SSHServerConfig struct {
	// ListenAddr is the TCP address to bind (defaults to 0.0.0.0:2222).
	ListenAddr string
	// CAPublicKey is the trusted che-ssh-ca Ed25519/RSA user CA public key. Required.
	CAPublicKey ssh.PublicKey
	// OwnerUPN is the workspace owner's Entra ID UPN required in the client's SSH user certificate. Required.
	OwnerUPN string
	// AdminPrincipals is an optional break-glass list of additional authorized certificate principals.
	AdminPrincipals []string
	// HostSigner is an optional SSH host key signer. If nil, loaded from HostKeyPath or auto-generated.
	HostSigner ssh.Signer
	// HostKeyPath is an optional path to load/persist the server Ed25519 host key.
	HostKeyPath string
	// DefaultShell is the shell used for exec and interactive shell sessions.
	DefaultShell string
	// WorkDir is the initial working directory for exec/shell commands.
	WorkDir string
	// Tracker records SSH exec, shell, and port-forward activity.
	Tracker *ActivityTracker
	// Clock overrides time.Now for ssh.CertChecker expiry verification (useful in tests).
	Clock func() time.Time
	// DialTimeout is the TCP dial timeout for direct-tcpip port forwarding.
	DialTimeout time.Duration
	// HandshakeTimeout caps pre-auth SSH handshake duration (defaults to 15s).
	HandshakeTimeout time.Duration
	// AllowNonLoopbackForward permits direct-tcpip port-forwarding to non-loopback hosts (default false; Cloud IMDS/link-local is always blocked).
	AllowNonLoopbackForward bool
	// Logger receives operational logs.
	Logger *log.Logger
}

// SSHServer implements a zero-trust, certificate-authenticated OpenSSH server.
type SSHServer struct {
	listenAddr              string
	caPubKeyBytes           []byte
	ownerUPN                string
	adminPrincipals         []string
	hostPublicKey           ssh.PublicKey
	sshConfig               *ssh.ServerConfig
	defaultShell            string
	workDir                 string
	tracker                 *ActivityTracker
	clock                   func() time.Time
	dialTimeout             time.Duration
	handshakeTimeout        time.Duration
	allowNonLoopbackForward bool
	logger                  *log.Logger

	mu       sync.Mutex
	listener net.Listener
	closed   bool
	wg       sync.WaitGroup
}

type principalConnMetadata struct {
	ssh.ConnMetadata
	principal string
}

func (p principalConnMetadata) User() string {
	return p.principal
}

// NewSSHServer initializes an SSHServer enforcing OpenSSH User Certificate authentication.
func NewSSHServer(cfg SSHServerConfig) (*SSHServer, error) {
	if cfg.CAPublicKey == nil {
		return nil, errors.New("CAPublicKey is required")
	}
	ownerUPN := strings.TrimSpace(cfg.OwnerUPN)
	if ownerUPN == "" {
		return nil, errors.New("OwnerUPN is required")
	}

	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = defaultSSHListenAddr
	}

	hostSigner := cfg.HostSigner
	if hostSigner == nil {
		var err error
		hostSigner, err = loadOrGenerateHostSigner(strings.TrimSpace(cfg.HostKeyPath))
		if err != nil {
			return nil, fmt.Errorf("init SSH host signer: %w", err)
		}
	}

	shellPath := strings.TrimSpace(cfg.DefaultShell)
	if shellPath == "" {
		if envShell := strings.TrimSpace(os.Getenv("SHELL")); envShell != "" {
			shellPath = envShell
		} else {
			shellPath = "/bin/sh"
		}
	}

	workDir := strings.TrimSpace(cfg.WorkDir)
	if workDir == "" {
		if info, err := os.Stat("/projects"); err == nil && info.IsDir() {
			workDir = "/projects"
		} else if home, err := os.UserHomeDir(); err == nil && home != "" {
			workDir = home
		}
	}

	clockFn := cfg.Clock
	if clockFn == nil {
		clockFn = time.Now
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}

	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	admins := make([]string, 0, len(cfg.AdminPrincipals))
	for _, p := range cfg.AdminPrincipals {
		p = strings.TrimSpace(p)
		if p != "" && p != ownerUPN {
			admins = append(admins, p)
		}
	}

	s := &SSHServer{
		listenAddr:              listenAddr,
		caPubKeyBytes:           cfg.CAPublicKey.Marshal(),
		ownerUPN:                ownerUPN,
		adminPrincipals:         admins,
		hostPublicKey:           hostSigner.PublicKey(),
		defaultShell:            shellPath,
		workDir:                 workDir,
		tracker:                 cfg.Tracker,
		clock:                   clockFn,
		dialTimeout:             dialTimeout,
		handshakeTimeout:        handshakeTimeout,
		allowNonLoopbackForward: cfg.AllowNonLoopbackForward,
		logger:                  logger,
	}

	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: s.authenticatePublicKey,
		ServerVersion:     "SSH-2.0-che-agent",
	}
	serverCfg.AddHostKey(hostSigner)
	s.sshConfig = serverCfg

	return s, nil
}

// HostPublicKey returns the server's active SSH host public key (or host certificate).
func (s *SSHServer) HostPublicKey() ssh.PublicKey {
	return s.hostPublicKey
}

// authenticatePublicKey strictly enforces CA-signed OpenSSH user certificates belonging to
// the workspace owner (or an explicitly configured break-glass admin principal), including
// CriticalOptions["source-address"] verification via ssh.CertChecker.Authenticate.
func (s *SSHServer) authenticatePublicKey(conn ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
	cert, ok := pubKey.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("unsigned SSH public key rejected: OpenSSH user certificate required")
	}

	checker := &ssh.CertChecker{
		SupportedCriticalOptions: []string{"force-command"},
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return auth != nil && bytes.Equal(auth.Marshal(), s.caPubKeyBytes)
		},
		Clock: s.clock,
	}

	matchedPrincipal := ""
	authPerms, ownerErr := checker.Authenticate(principalConnMetadata{ConnMetadata: conn, principal: s.ownerUPN}, cert)
	if ownerErr == nil {
		matchedPrincipal = s.ownerUPN
	} else {
		for _, adminPrincipal := range s.adminPrincipals {
			if p, err := checker.Authenticate(principalConnMetadata{ConnMetadata: conn, principal: adminPrincipal}, cert); err == nil {
				matchedPrincipal = adminPrincipal
				authPerms = p
				break
			}
		}
	}

	if matchedPrincipal == "" {
		s.logger.Printf("che-agent: rejected SSH cert key_id=%q principals=%v from %s: %v",
			cert.KeyId, cert.ValidPrincipals, conn.RemoteAddr(), ownerErr)
		return nil, fmt.Errorf("SSH certificate rejected for workspace owner %q: %w", s.ownerUPN, ownerErr)
	}

	perms := &ssh.Permissions{
		CriticalOptions: make(map[string]string, len(cert.CriticalOptions)),
		Extensions:      make(map[string]string, len(cert.Extensions)+2),
	}
	if authPerms != nil {
		for k, v := range authPerms.CriticalOptions {
			perms.CriticalOptions[k] = v
		}
		for k, v := range authPerms.Extensions {
			perms.Extensions[k] = v
		}
	}
	for k, v := range cert.CriticalOptions {
		perms.CriticalOptions[k] = v
	}
	for k, v := range cert.Extensions {
		perms.Extensions[k] = v
	}
	perms.Extensions["che-principal"] = matchedPrincipal
	perms.Extensions["che-key-id"] = cert.KeyId

	if s.tracker != nil {
		s.tracker.Record(SourceSSHAuth)
	}
	s.logger.Printf("che-agent: authenticated SSH cert principal=%q key_id=%q ssh_user=%q from %s",
		matchedPrincipal, cert.KeyId, conn.User(), conn.RemoteAddr())

	return perms, nil
}

// Start binds the TCP listener and begins serving SSH connections in the background.
func (s *SSHServer) Start(ctx context.Context) (net.Addr, error) {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", s.listenAddr, err)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return nil, errors.New("SSH server already closed")
	}
	s.listener = ln
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.acceptLoop(ctx, ln)
	}()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	return ln.Addr(), nil
}

// ListenAndServe starts the SSH server and blocks until ctx is cancelled or Close is called.
func (s *SSHServer) ListenAndServe(ctx context.Context) error {
	addr, err := s.Start(ctx)
	if err != nil {
		return err
	}
	s.logger.Printf("che-agent: SSH server listening on %s (owner=%s)", addr.String(), s.ownerUPN)
	s.Wait()
	return nil
}

// Close stops accepting new SSH connections.
func (s *SSHServer) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Wait blocks until the accept loop and all active SSH connection goroutines exit.
func (s *SSHServer) Wait() {
	s.wg.Wait()
}

func (s *SSHServer) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Printf("che-agent: accept error: %v", err)
			continue
		}

		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(ctx, c)
		}(rawConn)
	}
}

func (s *SSHServer) handleConn(parentCtx context.Context, rawConn net.Conn) {
	defer rawConn.Close()
	if tc, ok := rawConn.(*net.TCPConn); ok {
		// Inherited from elazzi/rsTerminal: disable Nagle algorithm for low-latency interactive keystrokes
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	// Enforce strict pre-authentication handshake deadline (15s default) to block slowloris / socket-exhaustion DoS.
	_ = rawConn.SetDeadline(time.Now().Add(s.handshakeTimeout))
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshConfig)
	if err != nil {
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	defer sshConn.Close()

	connCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	go func() {
		<-connCtx.Done()
		_ = sshConn.Close()
	}()

	// Handle global SSH requests (e.g., keepalive@openssh.com).
	go func() {
		for req := range reqs {
			switch req.Type {
			case "keepalive@openssh.com":
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()

	var chanWG sync.WaitGroup
	for newChan := range chans {
		switch newChan.ChannelType() {
		case "session":
			chanWG.Add(1)
			go func(nc ssh.NewChannel) {
				defer chanWG.Done()
				s.handleSessionChannel(connCtx, sshConn, nc)
			}(newChan)
		case "direct-tcpip":
			chanWG.Add(1)
			go func(nc ssh.NewChannel) {
				defer chanWG.Done()
				s.handleDirectTCPIPChannel(connCtx, sshConn, nc)
			}(newChan)
		default:
			_ = newChan.Reject(ssh.UnknownChannelType, fmt.Sprintf("unsupported channel type %q", newChan.ChannelType()))
		}
	}
	chanWG.Wait()
}

type execPayload struct {
	Command string
}

type envPayload struct {
	Name  string
	Value string
}

type subsystemPayload struct {
	Name string
}

type exitStatusPayload struct {
	Status uint32
}

func forcedCommandFromPerms(perms *ssh.Permissions) (string, bool) {
	if perms == nil || len(perms.CriticalOptions) == 0 {
		return "", false
	}
	cmd, exists := perms.CriticalOptions["force-command"]
	return strings.TrimSpace(cmd), exists
}

func (s *SSHServer) handleSessionChannel(ctx context.Context, sshConn *ssh.ServerConn, newChan ssh.NewChannel) {
	ch, requests, err := newChan.Accept()
	if err != nil {
		return
	}
	defer ch.Close()

	sessionEnv := make(map[string]string)
	forcedCmd, hasForcedCmd := forcedCommandFromPerms(sshConn.Permissions)

	for req := range requests {
		switch req.Type {
		case "env":
			var ep envPayload
			if err := ssh.Unmarshal(req.Payload, &ep); err == nil && isAllowedSSHEnv(ep.Name, ep.Value) {
				sessionEnv[ep.Name] = ep.Value
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			} else if req.WantReply {
				_ = req.Reply(false, nil)
			}

		case "pty-req":
			if !hasCertExtension(sshConn.Permissions, "permit-pty") {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "window-change":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "exec":
			var ep execPayload
			if err := ssh.Unmarshal(req.Payload, &ep); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			cmdToRun := ep.Command
			if hasForcedCmd {
				if forcedCmd == "" {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					return
				}
				cmdToRun = forcedCmd
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			exitCode := s.runCommand(ctx, ch, SourceSSHExec, sessionEnv, s.defaultShell, "-c", cmdToRun)
			sendExitStatus(ch, exitCode)
			return

		case "shell":
			if hasForcedCmd {
				if forcedCmd == "" {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					return
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				exitCode := s.runCommand(ctx, ch, SourceSSHExec, sessionEnv, s.defaultShell, "-c", forcedCmd)
				sendExitStatus(ch, exitCode)
				return
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			exitCode := s.runCommand(ctx, ch, SourceSSHShell, sessionEnv, s.defaultShell)
			sendExitStatus(ch, exitCode)
			return

		case "subsystem":
			var sp subsystemPayload
			if err := ssh.Unmarshal(req.Payload, &sp); err != nil {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				return
			}
			if sp.Name == "sftp" {
				if hasForcedCmd && forcedCmd != "internal-sftp" && !strings.HasSuffix(forcedCmd, "/sftp-server") {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					return
				}
				if sftpBin := findSFTPServer(); sftpBin != "" {
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
					exitCode := s.runCommand(ctx, ch, SourceSSHExec, sessionEnv, sftpBin)
					sendExitStatus(ch, exitCode)
					return
				}
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			return

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *SSHServer) runCommand(
	ctx context.Context,
	ch ssh.Channel,
	source ActivitySource,
	extraEnv map[string]string,
	name string,
	args ...string,
) uint32 {
	if s.tracker != nil {
		s.tracker.ConnectionOpened(source)
		defer s.tracker.ConnectionClosed()
	}

	cmd := exec.CommandContext(ctx, name, args...)
	if s.workDir != "" {
		cmd.Dir = s.workDir
	}
	cmd.Env = mergeEnv(os.Environ(), extraEnv)

	stdout := NewActivityWriter(ch, s.tracker, source, time.Second)
	stderr := NewActivityWriter(ch.Stderr(), s.tracker, source, time.Second)

	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_, _ = fmt.Fprintf(ch.Stderr(), "che-agent: stdin pipe error: %v\n", err)
		return 127
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_, _ = fmt.Fprintf(ch.Stderr(), "che-agent: failed to start %s: %v\n", name, err)
		return 127
	}

	// Copy SSH channel stdin in a detached goroutine so cmd.Wait() does not block
	// waiting for OpenSSH clients (including VS Code Remote-SSH) to send EOF before
	// receiving exit-status. Closing ch on return unblocks this goroutine cleanly.
	go func() {
		_, _ = io.Copy(stdinPipe, ch)
		_ = stdinPipe.Close()
	}()

	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code := exitErr.ExitCode()
			if code < 0 {
				return 1
			}
			return uint32(code)
		}
		_, _ = fmt.Fprintf(ch.Stderr(), "che-agent: failed to execute %s: %v\n", name, err)
		return 127
	}
	return 0
}

type directTCPIPRequest struct {
	DestAddr string
	DestPort uint32
	OrigAddr string
	OrigPort uint32
}

func resolveDirectTCPIPTarget(ctx context.Context, destAddr string, allowNonLoopback bool, timeout time.Duration) (string, error) {
	host := strings.TrimSpace(destAddr)
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return "", errors.New("empty direct-tcpip destination")
	}
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1", nil
	}
	checkIP := func(addr netip.Addr) (string, error) {
		u := addr.Unmap()
		if !u.IsValid() || u.IsUnspecified() || u.IsMulticast() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() ||
			agentIMDSv4Prefix.Contains(u) || agentIMDSv6Prefix.Contains(u) {
			return "", fmt.Errorf("direct-tcpip target %q is blocked (IMDS/link-local/multicast/unspecified forbidden)", u.String())
		}
		if !allowNonLoopback && !u.IsLoopback() {
			return "", fmt.Errorf("direct-tcpip target %q denied: only loopback (127.0.0.1/::1/localhost) forwarding is permitted", u.String())
		}
		return u.String(), nil
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		return checkIP(parsed)
	}
	if !allowNonLoopback {
		return "", fmt.Errorf("direct-tcpip hostname %q denied: only loopback (127.0.0.1/::1/localhost) forwarding is permitted", host)
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("resolve direct-tcpip target %q failed", host)
	}
	for _, ip := range ips {
		if _, err := checkIP(ip); err != nil {
			return "", err
		}
	}
	return ips[0].Unmap().String(), nil
}

func (s *SSHServer) handleDirectTCPIPChannel(ctx context.Context, sshConn *ssh.ServerConn, newChan ssh.NewChannel) {
	if !hasCertExtension(sshConn.Permissions, "permit-port-forwarding") {
		_ = newChan.Reject(ssh.Prohibited, "port forwarding not permitted by SSH certificate")
		return
	}

	var req directTCPIPRequest
	if err := ssh.Unmarshal(newChan.ExtraData(), &req); err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, "invalid direct-tcpip payload")
		return
	}
	if req.DestPort == 0 || req.DestPort > 65535 || strings.TrimSpace(req.DestAddr) == "" {
		_ = newChan.Reject(ssh.ConnectionFailed, "invalid direct-tcpip destination")
		return
	}

	validatedIP, err := resolveDirectTCPIPTarget(ctx, req.DestAddr, s.allowNonLoopbackForward, s.dialTimeout)
	if err != nil {
		_ = newChan.Reject(ssh.Prohibited, err.Error())
		return
	}

	target := net.JoinHostPort(validatedIP, strconv.Itoa(int(req.DestPort)))
	dialer := &net.Dialer{Timeout: s.dialTimeout}
	dstConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, fmt.Sprintf("dial %s failed: %v", target, err))
		return
	}
	defer dstConn.Close()

	ch, reqs, err := newChan.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)

	if s.tracker != nil {
		s.tracker.ConnectionOpened(SourceSSHPortForward)
		defer s.tracker.ConnectionClosed()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// SSH channel -> destination TCP socket.
	go func() {
		defer wg.Done()
		dstWriter := NewActivityWriter(dstConn, s.tracker, SourceSSHPortForward, time.Second)
		_, _ = io.Copy(dstWriter, ch)
		if tcpConn, ok := dstConn.(*net.TCPConn); ok {
			_ = tcpConn.CloseWrite()
		}
	}()

	// Destination TCP socket -> SSH channel.
	go func() {
		defer wg.Done()
		chWriter := NewActivityWriter(ch, s.tracker, SourceSSHPortForward, time.Second)
		_, _ = io.Copy(chWriter, dstConn)
		_ = ch.CloseWrite()
	}()

	wg.Wait()
}

func hasCertExtension(perms *ssh.Permissions, ext string) bool {
	if perms == nil || len(perms.Extensions) == 0 {
		return true
	}
	_, ok := perms.Extensions[ext]
	return ok
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(&exitStatusPayload{Status: code}))
}

// isAllowedSSHEnv restricts client-supplied SSH `env` requests strictly to safe
// locale/terminal variables (`TERM`, `COLORTERM`, `LANG`, `LC_*`), preventing
// override of `PATH`, `BASH_ENV`, `HTTP_PROXY`/`NO_PROXY`, or injection of BYO AI keys.
func isAllowedSSHEnv(name, value string) bool {
	if name == "" || len(name) > 64 || len(value) > 256 {
		return false
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	switch {
	case name == "TERM", name == "COLORTERM", name == "LANG":
		return true
	case strings.HasPrefix(name, "LC_") && len(name) > 3:
		for _, r := range name[3:] {
			if !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_') {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func mergeEnv(base []string, extra map[string]string) []string {
	if len(extra) == 0 {
		return base
	}
	out := make([]string, 0, len(base)+len(extra))
	out = append(out, base...)
	for k, v := range extra {
		out = append(out, k+"="+v)
	}
	return out
}

func findSFTPServer() string {
	candidates := []string{
		"/usr/lib/openssh/sftp-server",
		"/usr/libexec/openssh/sftp-server",
		"/usr/lib/ssh/sftp-server",
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath("sftp-server"); err == nil {
		return p
	}
	return ""
}

func loadOrGenerateHostSigner(path string) (ssh.Signer, error) {
	if path != "" {
		raw, err := os.ReadFile(path)
		if err == nil {
			return ssh.ParsePrivateKey(raw)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}

	if path != "" {
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err == nil {
			block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
			if dir := filepath.Dir(path); dir != "" && dir != "." {
				_ = os.MkdirAll(dir, 0o700)
			}
			_ = os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
		}
	}

	return signer, nil
}
