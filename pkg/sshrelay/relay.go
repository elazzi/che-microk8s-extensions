// SPDX-License-Identifier: EPL-2.0

// Package sshrelay provides a clean-room workspace SSH endpoint directory and
// authenticated HTTP Upgrade ("che-ssh-relay") socket relay so OpenSSH / VS Code
// Remote-SSH can connect via a single wildcard `Host che.*` ProxyCommand without
// per-workspace ~/.ssh/config edits or direct pod port exposure.
package sshrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RelayBufferSize is the 64 KiB pooled copy buffer size inherited from elazzi/rsTerminal's
// high-throughput SSH transport pipeline (cuts read/write syscalls & avoids per-session allocs).
const RelayBufferSize = 64 * 1024

const relayIdleDeadline = 30 * time.Minute

var (
	imdsIPv4Prefix = netip.MustParsePrefix("169.254.0.0/16")
	imdsIPv6Prefix = netip.MustParsePrefix("fd00:ec2::254/128")
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, RelayBufferSize)
		return &b
	},
}

func tuneTCPConn(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true) // Eliminates Nagle delay on interactive SSH keystrokes
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

// isBlockedRelayTargetIP rejects Cloud IMDS (169.254.0.0/16 & fd00:ec2::254/128),
// link-local unicast/multicast (fe80::/10, 169.254.0.0/16), multicast, broadcast,
// and unspecified (0.0.0.0, ::) addresses.
func isBlockedRelayTargetIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	u := addr.Unmap()
	if u.IsUnspecified() || u.IsMulticast() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() {
		return true
	}
	if imdsIPv4Prefix.Contains(u) || imdsIPv6Prefix.Contains(u) {
		return true
	}
	if u.Is4() && u == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	return false
}

// ValidateTargetHost verifies that host does not contain control/whitespace characters
// and, if an IP literal, is not a blocked IMDS/link-local/multicast/unspecified target.
func ValidateTargetHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return errors.New("target host is empty")
	}
	if strings.ContainsAny(h, " \t\r\n/\\") {
		return fmt.Errorf("invalid target host %q", host)
	}
	rawIP := strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if addr, err := netip.ParseAddr(rawIP); err == nil {
		if isBlockedRelayTargetIP(addr) {
			return fmt.Errorf("relay target IP %q is blocked (IMDS/link-local/multicast/unspecified forbidden)", rawIP)
		}
	}
	return nil
}

func dialSafeRelayTarget(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	return dialSafeRelayTargetWithCIDR(ctx, host, port, timeout, nil)
}

func dialSafeRelayTargetWithCIDR(ctx context.Context, host string, port int, timeout time.Duration, allowedCIDR *netip.Prefix) (net.Conn, error) {
	if err := ValidateTargetHost(host); err != nil {
		return nil, err
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %d", port)
	}
	cleanHost := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var targetIP netip.Addr
	if parsed, err := netip.ParseAddr(cleanHost); err == nil {
		if isBlockedRelayTargetIP(parsed) {
			return nil, fmt.Errorf("relay target IP %q is blocked (IMDS/link-local/multicast/unspecified forbidden)", cleanHost)
		}
		targetIP = parsed.Unmap()
		if allowedCIDR != nil && !allowedCIDR.Contains(targetIP) {
			return nil, fmt.Errorf("relay target IP %q is blocked (outside allowed CIDR %s)", targetIP.String(), allowedCIDR.String())
		}
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(resolveCtx, "ip", cleanHost)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", cleanHost, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %q returned zero IPs", cleanHost)
		}
		for _, ip := range ips {
			if isBlockedRelayTargetIP(ip) {
				return nil, fmt.Errorf("relay target %q resolved to blocked IP %q (IMDS/link-local/multicast/unspecified forbidden)", cleanHost, ip.String())
			}
			if allowedCIDR != nil && !allowedCIDR.Contains(ip.Unmap()) {
				return nil, fmt.Errorf("relay target %q resolved to blocked IP %q (outside allowed CIDR %s)", cleanHost, ip.Unmap().String(), allowedCIDR.String())
			}
		}
		targetIP = ips[0].Unmap()
	}

	dialer := &net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", net.JoinHostPort(targetIP.String(), strconv.Itoa(port)))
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

// RelayStatsReport carries per-instance SSH relay transport metrics pushed periodically
// by standalone che-ssh-relay replicas to POST /v1/ssh-relay/report on che-lifecycle-controller.
type RelayStatsReport struct {
	InstanceID        string    `json:"instance_id"`
	ActiveConnections int64     `json:"active_connections"`
	TotalConnections  int64     `json:"total_connections"`
	BytesIn           int64     `json:"bytes_in"`
	BytesOut          int64     `json:"bytes_out"`
	EndpointsCount    int       `json:"endpoints_count"`
	UpdatedAt         time.Time `json:"updated_at"`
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
	mu                sync.RWMutex
	endpoints         map[string]Endpoint
	resolvedEndpoints map[string]struct{}
	stateFile         string
	onClose           ConnectionHook
	validateToken     func(token string) bool
	internalValidator func(token string) bool
	dynamicResolve    func(workspace string) (Endpoint, bool)
	allowedTargetCIDR *netip.Prefix

	activeSessions atomic.Int64
	totalSessions  atomic.Int64
	totalBytesIn   atomic.Int64
	totalBytesOut  atomic.Int64
}

// SetAllowedTargetCIDR restricts relayed target IPs to cidr in a thread-safe manner.
// An empty string clears any CIDR restriction.
func (r *Relay) SetAllowedTargetCIDR(cidr string) error {
	trimmed := strings.TrimSpace(cidr)
	if trimmed == "" {
		r.mu.Lock()
		r.allowedTargetCIDR = nil
		r.mu.Unlock()
		return nil
	}
	prefix, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return fmt.Errorf("invalid allowed target CIDR %q: %w", cidr, err)
	}
	masked := prefix.Masked()
	r.mu.Lock()
	r.allowedTargetCIDR = &masked
	r.mu.Unlock()
	return nil
}

// AllowedTargetCIDR returns the currently configured allowed target CIDR, or "" if unrestricted.
func (r *Relay) AllowedTargetCIDR() string {
	r.mu.RLock()
	p := r.allowedTargetCIDR
	r.mu.RUnlock()
	if p == nil {
		return ""
	}
	return p.String()
}

// SetTokenValidator configures a bearer-token validator enforced across /v1/ssh-relay/*,
// /v1/ssh-endpoints/*, and /v1/ssh-relay/stats.
func (r *Relay) SetTokenValidator(fn func(token string) bool) {
	r.mu.Lock()
	r.validateToken = fn
	r.mu.Unlock()
}

// SetInternalTokenValidator configures an optional control-plane validator strictly
// required for POST /v1/ssh-endpoints mutations when set.
func (r *Relay) SetInternalTokenValidator(fn func(token string) bool) {
	r.mu.Lock()
	r.internalValidator = fn
	r.mu.Unlock()
}

// Stats returns live SSH relay throughput and transport tuning telemetry.
func (r *Relay) Stats() RelayStats {
	r.mu.RLock()
	n := len(r.endpoints)
	for k := range r.resolvedEndpoints {
		if _, ok := r.endpoints[k]; !ok {
			n++
		}
	}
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
		endpoints:         make(map[string]Endpoint),
		resolvedEndpoints: make(map[string]struct{}),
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
	filtered := make(map[string]Endpoint, len(m))
	for k, ep := range m {
		if ValidateTargetHost(ep.Host) == nil && ep.Workspace != "" {
			filtered[k] = ep
		}
	}
	r.endpoints = filtered
	return nil
}

func (r *Relay) persistLocked() {
	if r.stateFile == "" {
		return
	}
	if dir := filepath.Dir(r.stateFile); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o700)
	}
	raw, err := json.MarshalIndent(r.endpoints, "", "  ")
	if err != nil {
		return
	}
	tmp := r.stateFile + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, r.stateFile)
	}
}

// Register stores or updates a workspace SSH endpoint after validating that the target
// host is not a Cloud IMDS / link-local / multicast / unspecified address.
func (r *Relay) Register(ep Endpoint) error {
	ep.Workspace = strings.TrimSpace(ep.Workspace)
	ep.Host = strings.TrimSpace(ep.Host)
	if ep.Workspace == "" || ep.Host == "" {
		return fmt.Errorf("workspace and host are required")
	}
	if strings.ContainsAny(ep.Workspace, " \t\r\n/\\") {
		return fmt.Errorf("invalid workspace name %q", ep.Workspace)
	}
	if err := ValidateTargetHost(ep.Host); err != nil {
		return err
	}
	if ep.Port <= 0 || ep.Port > 65535 {
		ep.Port = 2222
	}
	r.mu.Lock()
	if r.allowedTargetCIDR != nil {
		rawIP := strings.TrimSuffix(strings.TrimPrefix(ep.Host, "["), "]")
		if addr, err := netip.ParseAddr(rawIP); err == nil {
			u := addr.Unmap()
			if !r.allowedTargetCIDR.Contains(u) {
				cidrStr := r.allowedTargetCIDR.String()
				r.mu.Unlock()
				return fmt.Errorf("relay target IP %q is blocked (outside allowed CIDR %s)", u.String(), cidrStr)
			}
		}
	}
	r.endpoints[ep.Workspace] = ep
	r.persistLocked()
	r.mu.Unlock()
	return nil
}

// SetDynamicResolver configures an optional stateless endpoint resolver invoked on cache
// misses (e.g. querying che-lifecycle-controller /v1/ws/<ws> across horizontally scaled replicas).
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
		ep, found := resolver(key)
		if found && key != "" {
			r.mu.Lock()
			if r.resolvedEndpoints == nil {
				r.resolvedEndpoints = make(map[string]struct{})
			}
			r.resolvedEndpoints[key] = struct{}{}
			r.mu.Unlock()
		}
		return ep, found
	}
	return Endpoint{}, false
}

// NewLifecycleConnectionHook constructs a ConnectionHook that pushes completed SSH relay
// sessions to POST /v1/connections and POST /v1/insights/record on che-lifecycle-controller.
func NewLifecycleConnectionHook(lifecycleURL, internalToken string) ConnectionHook {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	tok := strings.TrimSpace(internalToken)
	client := &http.Client{Timeout: 3 * time.Second}

	postJSON := func(path string, payload any) {
		if base == "" {
			return
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(raw))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("X-Che-Internal-Token", tok)
		}
		if resp, err := client.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
	}

	return func(workspace, ownerUPN, sourceIP string, startedAt time.Time, durationSec float64, bytesIn, bytesOut int64) {
		postJSON("/v1/connections", map[string]any{
			"workspace":    workspace,
			"user_upn":     ownerUPN,
			"protocol":     "ssh-relay",
			"source_ip":    sourceIP,
			"started_at":   startedAt.UTC(),
			"duration_sec": durationSec,
			"bytes_in":     bytesIn,
			"bytes_out":    bytesOut,
			"status":       "closed",
		})
		activeMins := durationSec / 60.0
		if activeMins < 0.1 {
			activeMins = 0.1
		}
		postJSON("/v1/insights/record", map[string]any{
			"user_upn":        ownerUPN,
			"workspace":       workspace,
			"ide":             "windows-vscode-ssh",
			"copilot_enabled": true,
			"active_minutes":  activeMins,
			"timestamp":       time.Now().UTC(),
		})
	}
}

// ReportStatsOnce pushes a point-in-time RelayStatsReport to POST /v1/ssh-relay/report
// on che-lifecycle-controller authenticated by X-Che-Internal-Token.
func (r *Relay) ReportStatsOnce(ctx context.Context, lifecycleURL, internalToken, instanceID string) error {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" {
		return nil
	}
	inst := strings.TrimSpace(instanceID)
	if inst == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			inst = strings.TrimSpace(h)
		} else {
			inst = "che-ssh-relay"
		}
	}
	st := r.Stats()
	report := RelayStatsReport{
		InstanceID:        inst,
		ActiveConnections: st.ActiveSessions,
		TotalConnections:  st.TotalSessions,
		BytesIn:           st.TotalBytesIn,
		BytesOut:          st.TotalBytesOut,
		EndpointsCount:    st.EndpointsCount,
		UpdatedAt:         time.Now().UTC(),
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, base+"/v1/ssh-relay/report", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := strings.TrimSpace(internalToken); tok != "" {
		req.Header.Set("X-Che-Internal-Token", tok)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("POST /v1/ssh-relay/report returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// StartTelemetryReporter wires a completed-session ConnectionHook (if none is already set)
// pushing session records to POST /v1/connections + POST /v1/insights/record, and starts a
// background loop pushing live RelayStatsReport snapshots to POST /v1/ssh-relay/report.
func (r *Relay) StartTelemetryReporter(ctx context.Context, lifecycleURL, internalToken, instanceID string, interval time.Duration) {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" {
		return
	}
	if interval <= 0 {
		interval = 10 * time.Second
	}
	inst := strings.TrimSpace(instanceID)
	if inst == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			inst = strings.TrimSpace(h)
		} else {
			inst = "che-ssh-relay"
		}
	}

	r.mu.Lock()
	if r.onClose == nil {
		r.onClose = NewLifecycleConnectionHook(base, internalToken)
	}
	r.mu.Unlock()

	go func() {
		_ = r.ReportStatsOnce(ctx, base, internalToken, inst)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = r.ReportStatsOnce(ctx, base, internalToken, inst)
			}
		}
	}()
}

func extractBearerOrInternalToken(req *http.Request) (bearer string, internal string) {
	internal = strings.TrimSpace(req.Header.Get("X-Che-Internal-Token"))
	authHdr := strings.TrimSpace(req.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		bearer = strings.TrimSpace(authHdr[7:])
	}
	return bearer, internal
}

func (r *Relay) authorizeReadOrRelay(w http.ResponseWriter, req *http.Request) bool {
	r.mu.RLock()
	validator := r.validateToken
	internalVal := r.internalValidator
	r.mu.RUnlock()

	envInternal := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	if validator == nil && internalVal == nil && envInternal == "" {
		return true
	}

	bearer, internalHdr := extractBearerOrInternalToken(req)
	if envInternal != "" && internalHdr != "" && subtle.ConstantTimeCompare([]byte(internalHdr), []byte(envInternal)) == 1 {
		return true
	}
	if internalVal != nil && internalHdr != "" && internalVal(internalHdr) {
		return true
	}
	if validator != nil && bearer != "" && validator(bearer) {
		return true
	}
	if envInternal != "" && bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(envInternal)) == 1 {
		return true
	}
	http.Error(w, "unauthorized: valid relay bearer token or internal token required", http.StatusUnauthorized)
	return false
}

func (r *Relay) authorizeEndpointWrite(w http.ResponseWriter, req *http.Request) bool {
	r.mu.RLock()
	validator := r.validateToken
	internalVal := r.internalValidator
	r.mu.RUnlock()

	envInternal := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN"))
	if validator == nil && internalVal == nil && envInternal == "" {
		return true
	}

	bearer, internalHdr := extractBearerOrInternalToken(req)
	if internalVal != nil {
		tok := internalHdr
		if tok == "" {
			tok = bearer
		}
		if tok != "" && internalVal(tok) {
			return true
		}
		http.Error(w, "unauthorized: valid internal control-plane token required", http.StatusUnauthorized)
		return false
	}
	if envInternal != "" {
		if internalHdr != "" && subtle.ConstantTimeCompare([]byte(internalHdr), []byte(envInternal)) == 1 {
			return true
		}
		if bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(envInternal)) == 1 {
			return true
		}
		if validator != nil && bearer != "" && validator(bearer) {
			return true
		}
		http.Error(w, "unauthorized: valid internal control-plane token required", http.StatusUnauthorized)
		return false
	}
	if validator != nil && bearer != "" && validator(bearer) {
		return true
	}
	http.Error(w, "unauthorized: valid authentication token required", http.StatusUnauthorized)
	return false
}

type idleTimeoutConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(p)
}

func (c *idleTimeoutConn) Write(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Write(p)
}

// HTTPHandler serves:
//   - POST /v1/ssh-endpoints               (authenticated control-plane registration)
//   - GET  /v1/ssh-endpoints/<workspace>   (authenticated endpoint resolution)
//   - GET  /v1/ssh-relay/stats             (authenticated telemetry)
//   - GET/POST /v1/ssh-relay/<workspace>   (authenticated HTTP 101 Upgrade raw TCP tunnel)
func (r *Relay) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ssh-endpoints", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !r.authorizeEndpointWrite(w, req) {
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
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
		if !r.authorizeReadOrRelay(w, req) {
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
		if !r.authorizeReadOrRelay(w, req) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Stats())
	})

	mux.HandleFunc("/v1/ssh-relay/", func(w http.ResponseWriter, req *http.Request) {
		if !r.authorizeReadOrRelay(w, req) {
			return
		}
		ws := strings.TrimPrefix(req.URL.Path, "/v1/ssh-relay/")
		ep, ok := r.Lookup(ws)
		if !ok {
			http.Error(w, "workspace ssh endpoint not found", http.StatusNotFound)
			return
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), "che-ssh-relay") {
			http.Error(w, "Upgrade: che-ssh-relay header required", http.StatusUpgradeRequired)
			return
		}

		r.mu.RLock()
		var allowedCIDR *netip.Prefix
		if r.allowedTargetCIDR != nil {
			cp := *r.allowedTargetCIDR
			allowedCIDR = &cp
		}
		r.mu.RUnlock()

		backendConn, err := dialSafeRelayTargetWithCIDR(req.Context(), ep.Host, ep.Port, 5*time.Second, allowedCIDR)
		if err != nil {
			status := http.StatusBadGateway
			if strings.Contains(err.Error(), "blocked") {
				status = http.StatusForbidden
			}
			http.Error(w, fmt.Sprintf("dial workspace %s: %v", ws, err), status)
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

		wrappedBackend := &idleTimeoutConn{Conn: backendConn, idle: relayIdleDeadline}
		wrappedClient := &idleTimeoutConn{Conn: clientConn, idle: relayIdleDeadline}
		var clientReader io.Reader = wrappedClient
		if clientRW != nil && clientRW.Reader.Buffered() > 0 {
			clientReader = io.MultiReader(io.LimitReader(clientRW.Reader, int64(clientRW.Reader.Buffered())), wrappedClient)
		}

		startedAt := time.Now().UTC()
		var bytesIn, bytesOut atomic.Int64
		done := make(chan struct{}, 2)
		go func() {
			bufPtr := relayBufPool.Get().(*[]byte)
			defer relayBufPool.Put(bufPtr)
			n, _ := io.CopyBuffer(wrappedBackend, clientReader, *bufPtr)
			bytesIn.Store(n)
			r.totalBytesIn.Add(n)
			if tc, ok := backendConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			done <- struct{}{}
		}()
		go func() {
			bufPtr := relayBufPool.Get().(*[]byte)
			defer relayBufPool.Put(bufPtr)
			n, _ := io.CopyBuffer(wrappedClient, wrappedBackend, *bufPtr)
			bytesOut.Store(n)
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
			hook(ws, ep.OwnerUPN, req.RemoteAddr, startedAt, time.Since(startedAt).Seconds(), bytesIn.Load(), bytesOut.Load())
		}
	})
	return mux
}

// DialRelay connects to a remote Relay's /v1/ssh-relay/<workspace> endpoint over HTTP
// or TLS 1.3 HTTPS Upgrade ("che-ssh-relay") and returns a raw bidirectional net.Conn.
func DialRelay(baseURL, workspace, bearerToken string) (net.Conn, *bufio.Reader, error) {
	return DialRelayTLS(baseURL, workspace, bearerToken, nil)
}

// DialRelayTLS connects to a remote Relay with an optional custom *tls.Config (always enforcing TLS >= 1.3 on https://).
func DialRelayTLS(baseURL, workspace, bearerToken string, customTLS *tls.Config) (net.Conn, *bufio.Reader, error) {
	ws := strings.TrimSpace(workspace)
	if ws == "" {
		return nil, nil, errors.New("workspace name is required")
	}
	tok := strings.TrimSpace(bearerToken)
	if strings.ContainsAny(tok, "\r\n") {
		return nil, nil, errors.New("invalid bearer token: must not contain CR/LF")
	}

	rawURL := strings.TrimSpace(baseURL)
	if rawURL == "" {
		return nil, nil, errors.New("relay baseURL is required")
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "http://" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, fmt.Errorf("parse relay URL %q: %w", baseURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, nil, fmt.Errorf("unsupported relay URL scheme %q (expected http or https)", parsed.Scheme)
	}
	hostname := parsed.Hostname()
	if hostname == "" || strings.ContainsAny(parsed.Host, "\r\n \t") {
		return nil, nil, fmt.Errorf("invalid relay host in %q", baseURL)
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialAddr := net.JoinHostPort(hostname, port)

	basePath := strings.TrimRight(parsed.EscapedPath(), "/")
	reqPath := basePath + "/v1/ssh-relay/" + url.PathEscape(ws)

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if scheme == "https" {
		var tlsCfg *tls.Config
		if customTLS != nil {
			tlsCfg = customTLS.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		tlsCfg.MinVersion = tls.VersionTLS13
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = hostname
		}
		conn, err = tls.DialWithDialer(dialer, "tcp", dialAddr, tlsCfg)
	} else {
		conn, err = dialer.Dial("tcp", dialAddr)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("dial relay %s (%s): %w", dialAddr, scheme, err)
	}
	tuneTCPConn(conn)

	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: che-ssh-relay\r\n", reqPath, parsed.Host)
	if tok != "" {
		fmt.Fprintf(&b, "Authorization: Bearer %s\r\n", tok)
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
