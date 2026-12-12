// SPDX-License-Identifier: EPL-2.0

// Package sshrelay provides a clean-room workspace SSH endpoint directory and
// authenticated HTTP Upgrade ("che-ssh-relay") socket relay so OpenSSH / VS Code
// Remote-SSH can connect via a single wildcard `Host che.*` ProxyCommand without
// per-workspace ~/.ssh/config edits or direct pod port exposure.
package sshrelay

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RelayBufferSize is the 64 KiB pooled copy buffer size inherited from elazzi/rsTerminal's
// high-throughput SSH transport pipeline (cuts read/write syscalls & avoids per-session allocs).
const RelayBufferSize = 64 * 1024

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, RelayBufferSize)
		return &b
	},
}

func tuneTCPConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true) // Eliminates Nagle delay on interactive SSH keystrokes
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

// RelayStats reports live SSH relay throughput & transport tuning metrics.
type RelayStats struct {
	ActiveSessions int64 `json:"active_sessions"`
	TotalSessions  int64 `json:"total_sessions"`
	TotalBytesIn   int64 `json:"total_bytes_in"`
	TotalBytesOut  int64 `json:"total_bytes_out"`
	BufferSizeKiB  int   `json:"buffer_size_kib"`
	TCPNoDelay     bool  `json:"tcp_nodelay"`
	EndpointsCount int   `json:"endpoints_count"`
}

// Endpoint describes a workspace's routable IPv4 and che-agent SSH port.
type Endpoint struct {
	Workspace string `json:"workspace"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	OwnerUPN  string `json:"owner_upn,omitempty"`
}

// ConnectionHook is invoked when an authenticated SSH relay tunnel closes with exact session stats.
type ConnectionHook func(workspace, ownerUPN, sourceIP string, startedAt time.Time, durationSec float64, bytesIn, bytesOut int64)

// Relay maintains registered workspace SSH endpoints and upgrades authenticated
// HTTP connections into bidirectional raw TCP streams to the workspace's che-agent.
type Relay struct {
	mu             sync.RWMutex
	endpoints      map[string]Endpoint
	stateFile      string
	onClose        ConnectionHook
	validateToken  func(token string) bool
	dynamicResolve func(workspace string) (Endpoint, bool)

	activeSessions atomic.Int64
	totalSessions  atomic.Int64
	totalBytesIn   atomic.Int64
	totalBytesOut  atomic.Int64
}

// SetTokenValidator configures an optional bearer-token validator enforced at the
// HTTP 101 Upgrade edge before dialing any workspace che-agent TCP port (closing P2-1).
func (r *Relay) SetTokenValidator(fn func(token string) bool) {
	r.mu.Lock()
	r.validateToken = fn
	r.mu.Unlock()
}

// Stats returns live SSH relay throughput and transport tuning telemetry.
func (r *Relay) Stats() RelayStats {
	r.mu.RLock()
	n := len(r.endpoints)
	r.mu.RUnlock()
	return RelayStats{
		ActiveSessions: r.activeSessions.Load(),
		TotalSessions:  r.totalSessions.Load(),
		TotalBytesIn:   r.totalBytesIn.Load(),
		TotalBytesOut:  r.totalBytesOut.Load(),
		BufferSizeKiB:  RelayBufferSize / 1024,
		TCPNoDelay:     true,
		EndpointsCount: n,
	}
}

// SetConnectionHook registers a callback invoked when any SSH relay session finishes.
func (r *Relay) SetConnectionHook(h ConnectionHook) {
	r.mu.Lock()
	r.onClose = h
	r.mu.Unlock()
}

// NewRelay creates an sshrelay Relay.
func NewRelay() *Relay {
	return &Relay{
		endpoints: make(map[string]Endpoint),
	}
}

// SetStateFile loads persisted endpoints and writes future mutations atomically.
func (r *Relay) SetStateFile(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stateFile = strings.TrimSpace(path)
	if r.stateFile == "" {
		return nil
	}
	raw, err := os.ReadFile(r.stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var m map[string]Endpoint
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if m != nil {
		r.endpoints = m
	}
	return nil
}

func (r *Relay) persistLocked() {
	if r.stateFile == "" {
		return
	}
	if dir := filepath.Dir(r.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	raw, err := json.MarshalIndent(r.endpoints, "", "  ")
	if err != nil {
		return
	}
	tmp := r.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o640) == nil {
		_ = os.Rename(tmp, r.stateFile)
	}
}

// Register stores or updates a workspace SSH endpoint.
func (r *Relay) Register(ep Endpoint) error {
	ep.Workspace = strings.TrimSpace(ep.Workspace)
	ep.Host = strings.TrimSpace(ep.Host)
	if ep.Workspace == "" || ep.Host == "" {
		return fmt.Errorf("workspace and host are required")
	}
	if ep.Port <= 0 || ep.Port > 65535 {
		ep.Port = 2222
	}
	r.mu.Lock()
	r.endpoints[ep.Workspace] = ep
	r.persistLocked()
	r.mu.Unlock()
	return nil
}

// SetDynamicResolver configures an optional stateless endpoint resolver invoked on cache
// misses (e.g. querying che-lifecycle-controller /v1/ws/<ws> or PostgreSQL across 3+
// horizontally scaled che-ssh-relay replicas).
func (r *Relay) SetDynamicResolver(fn func(workspace string) (Endpoint, bool)) {
	r.mu.Lock()
	r.dynamicResolve = fn
	r.mu.Unlock()
}

// Lookup retrieves the SSH endpoint for workspace (checking local registry first, then dynamic resolver).
func (r *Relay) Lookup(workspace string) (Endpoint, bool) {
	key := strings.TrimSpace(workspace)
	r.mu.RLock()
	ep, ok := r.endpoints[key]
	resolver := r.dynamicResolve
	r.mu.RUnlock()
	if ok {
		return ep, true
	}
	if resolver != nil {
		return resolver(key)
	}
	return Endpoint{}, false
}

// HTTPHandler serves:
//   - POST /v1/ssh-endpoints               (register workspace host:port)
//   - GET  /v1/ssh-endpoints/<workspace>   (resolve routable IPv4:port for direct mode)
//   - GET/POST /v1/ssh-relay/<workspace>   (HTTP 101 Upgrade: che-ssh-relay raw TCP tunnel)
func (r *Relay) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ssh-endpoints", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var ep Endpoint
		if err := json.NewDecoder(req.Body).Decode(&ep); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := r.Register(ep); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(ep)
	})

	mux.HandleFunc("/v1/ssh-endpoints/", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ws := strings.TrimPrefix(req.URL.Path, "/v1/ssh-endpoints/")
		ep, ok := r.Lookup(ws)
		if !ok {
			http.Error(w, "workspace ssh endpoint not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ep)
	})

	mux.HandleFunc("/v1/ssh-relay/stats", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Stats())
	})

	mux.HandleFunc("/v1/ssh-relay/", func(w http.ResponseWriter, req *http.Request) {
		ws := strings.TrimPrefix(req.URL.Path, "/v1/ssh-relay/")
		r.mu.RLock()
		validator := r.validateToken
		r.mu.RUnlock()
		if validator != nil {
			authHdr := strings.TrimSpace(req.Header.Get("Authorization"))
			tok := ""
			if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
				tok = strings.TrimSpace(authHdr[7:])
			}
			if tok == "" || !validator(tok) {
				http.Error(w, "unauthorized: valid relay bearer token required", http.StatusUnauthorized)
				return
			}
		}
		ep, ok := r.Lookup(ws)
		if !ok {
			http.Error(w, "workspace ssh endpoint not found", http.StatusNotFound)
			return
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), "che-ssh-relay") {
			http.Error(w, "Upgrade: che-ssh-relay header required", http.StatusUpgradeRequired)
			return
		}

		backendConn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ep.Host, ep.Port), 5*time.Second)
		if err != nil {
			http.Error(w, fmt.Sprintf("dial workspace %s: %v", ws, err), http.StatusBadGateway)
			return
		}
		tuneTCPConn(backendConn)

		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = backendConn.Close()
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		clientConn, clientRW, err := hj.Hijack()
		if err != nil {
			_ = backendConn.Close()
			return
		}
		tuneTCPConn(clientConn)
		defer clientConn.Close()
		defer backendConn.Close()

		_, _ = clientRW.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: che-ssh-relay\r\n\r\n")
		if err := clientRW.Flush(); err != nil {
			return
		}

		r.activeSessions.Add(1)
		r.totalSessions.Add(1)
		defer r.activeSessions.Add(-1)

		startedAt := time.Now().UTC()
		var bytesIn, bytesOut int64
		done := make(chan struct{}, 2)
		go func() {
			bufPtr := relayBufPool.Get().(*[]byte)
			defer relayBufPool.Put(bufPtr)
			n, _ := io.CopyBuffer(backendConn, clientRW, *bufPtr)
			bytesIn = n
			r.totalBytesIn.Add(n)
			if tc, ok := backendConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			done <- struct{}{}
		}()
		go func() {
			bufPtr := relayBufPool.Get().(*[]byte)
			defer relayBufPool.Put(bufPtr)
			n, _ := io.CopyBuffer(clientConn, backendConn, *bufPtr)
			bytesOut = n
			r.totalBytesOut.Add(n)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			done <- struct{}{}
		}()
		<-done
		r.mu.RLock()
		hook := r.onClose
		r.mu.RUnlock()
		if hook != nil {
			hook(ws, ep.OwnerUPN, req.RemoteAddr, startedAt, time.Since(startedAt).Seconds(), bytesIn, bytesOut)
		}
	})
	return mux
}

// DialRelay connects to a remote Relay's /v1/ssh-relay/<workspace> endpoint over HTTP
// Upgrade ("che-ssh-relay") and returns a raw bidirectional net.Conn for OpenSSH stdio.
func DialRelay(baseURL, workspace, bearerToken string) (net.Conn, *bufio.Reader, error) {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u = strings.TrimPrefix(u, "http://")
	u = strings.TrimPrefix(u, "https://")
	hostPort, pathPrefix, _ := strings.Cut(u, "/")
	if !strings.Contains(hostPort, ":") {
		hostPort += ":80"
	}
	reqPath := "/v1/ssh-relay/" + workspace
	if pathPrefix != "" {
		reqPath = "/" + pathPrefix + reqPath
	}

	conn, err := net.DialTimeout("tcp", hostPort, 10*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("dial relay %s: %w", hostPort, err)
	}
	tuneTCPConn(conn)

	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: che-ssh-relay\r\n", reqPath, hostPort)
	if strings.TrimSpace(bearerToken) != "" {
		fmt.Fprintf(&b, "Authorization: Bearer %s\r\n", strings.TrimSpace(bearerToken))
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	br := bufio.NewReaderSize(conn, RelayBufferSize)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("read relay handshake: %w", err)
	}
	if !strings.Contains(statusLine, "101") {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("relay rejected upgrade: %s", strings.TrimSpace(statusLine))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return conn, br, nil
}
