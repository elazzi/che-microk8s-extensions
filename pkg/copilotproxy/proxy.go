// SPDX-License-Identifier: EPL-2.0

package copilotproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/metrics"
)

const defaultTunnelIdleTimeout = 10 * time.Minute

var (
	proxyIMDSv4Prefix  = netip.MustParsePrefix("169.254.0.0/16")
	proxyIMDSv6Prefix  = netip.MustParsePrefix("fd00:ec2::254/128")
	proxyZeroNetPrefix = netip.MustParsePrefix("0.0.0.0/8")
	proxyCGNATPrefix   = netip.MustParsePrefix("100.64.0.0/10")
)

// DialFunc dials an upstream TCP endpoint for allowed proxy tunnels.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// LookupNetIPFunc resolves a hostname to netip.Addr values (injectable in unit tests to simulate DNS rebinding).
type LookupNetIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// IsBlockedUpstreamIP checks whether ip is a Cloud IMDS, link-local, multicast,
// unspecified, RFC1918/ULA private, CGNAT, or (unless allowLoopback is true) loopback address.
func IsBlockedUpstreamIP(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	u := addr.Unmap()
	if u.IsUnspecified() || u.IsMulticast() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() {
		return true
	}
	if proxyIMDSv4Prefix.Contains(u) || proxyIMDSv6Prefix.Contains(u) || proxyZeroNetPrefix.Contains(u) || proxyCGNATPrefix.Contains(u) {
		return true
	}
	if u.IsPrivate() {
		return true
	}
	if u.Is4() && u == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	if u.IsLoopback() {
		return !allowLoopback
	}
	return false
}

// Proxy is an L7 HTTP/HTTPS CONNECT forward proxy enforcing a strict
// GitHub Copilot Enterprise-only allowlist, DNS-rebinding/IMDS SSRF protection,
// authenticated internal admin endpoints, and per-connection SIEM audit logging.
type Proxy struct {
	mu                sync.RWMutex
	policy            *Policy
	pods              PodDirectory
	audit             audit.Recorder
	auditHandler      http.HandlerFunc
	metrics           *metrics.Registry
	dialContext       DialFunc
	customDialer      bool
	lookupNetIP       LookupNetIPFunc
	adminToken        string
	tunnelIdleTimeout time.Duration
	httpClient        *http.Client
	lastRuntimeSnap   *RuntimePolicySnapshot
}

// Option customizes a Proxy instance.
type Option func(*Proxy)

// WithPodDirectory attaches a Pod-IP -> Workspace/Actor directory for audit enrichment.
func WithPodDirectory(dir PodDirectory) Option {
	return func(p *Proxy) {
		p.pods = dir
	}
}

// WithAuditRecorder attaches a structured audit logger for egress allow/deny events.
func WithAuditRecorder(rec audit.Recorder) Option {
	return func(p *Proxy) {
		p.audit = rec
		if l, ok := rec.(*audit.Logger); ok && l != nil {
			p.auditHandler = l.HandleAudit
		}
	}
}

// WithDialContext overrides the upstream dialer (useful for custom routing or tests).
func WithDialContext(fn DialFunc) Option {
	return func(p *Proxy) {
		if fn != nil {
			p.dialContext = fn
			p.customDialer = true
		}
	}
}

// WithResolver overrides DNS IP resolution inside the built-in DNS-rebinding-safe dialer.
func WithResolver(fn LookupNetIPFunc) Option {
	return func(p *Proxy) {
		if fn != nil {
			p.lookupNetIP = fn
		}
	}
}

// WithAdminToken requires X-Che-Internal-Token or Authorization: Bearer <token>
// on /v1/pods and /v1/audit endpoints.
func WithAdminToken(token string) Option {
	return func(p *Proxy) {
		p.adminToken = strings.TrimSpace(token)
	}
}

// WithTunnelIdleTimeout overrides the sliding idle deadline on hijacked CONNECT tunnels.
func WithTunnelIdleTimeout(d time.Duration) Option {
	return func(p *Proxy) {
		if d > 0 {
			p.tunnelIdleTimeout = d
		}
	}
}

// NewProxy constructs a new L7 GitHub Copilot Enterprise egress Proxy.
func NewProxy(policy *Policy, opts ...Option) *Proxy {
	rawDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	reg := metrics.NewRegistry()
	reg.RegisterHelp("che_copilot_egress_total", "counter", "Total GitHub Copilot Enterprise egress proxy decisions by outcome and target host.")
	p := &Proxy{
		policy:            policy,
		metrics:           reg,
		lookupNetIP:       net.DefaultResolver.LookupNetIP,
		tunnelIdleTimeout: defaultTunnelIdleTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	if !p.customDialer {
		p.dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address %q: %w", address, err)
			}
			cleanHost := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
			allowLoopback := p.currentPolicy().AllowLoopbackDial()

			if parsed, pErr := netip.ParseAddr(cleanHost); pErr == nil {
				if IsBlockedUpstreamIP(parsed, allowLoopback) {
					return nil, fmt.Errorf("egress to blocked IP %q is forbidden (IMDS/private/link-local/loopback SSRF protection)", parsed.String())
				}
				return rawDialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
			}

			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			ips, err := p.lookupNetIP(rctx, "ip", cleanHost)
			if err != nil {
				return nil, fmt.Errorf("resolve %q: %w", cleanHost, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("resolve %q returned no IP addresses", cleanHost)
			}
			for _, ip := range ips {
				if IsBlockedUpstreamIP(ip, allowLoopback) {
					return nil, fmt.Errorf("DNS rebinding / internal IP blocked: %q resolved to forbidden IP %q", cleanHost, ip.String())
				}
			}
			validatedAddr := net.JoinHostPort(ips[0].Unmap().String(), port)
			return rawDialer.DialContext(ctx, network, validatedAddr)
		}
	}
	p.httpClient = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext:           p.dialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			IdleConnTimeout:       60 * time.Second,
			MaxIdleConns:          256,
			MaxIdleConnsPerHost:   32,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return p
}

// SetPolicy atomically swaps the active egress Policy (e.g. on ConfigMap reload),
// preserving any runtime control-plane snapshot applied via ApplyRuntimePolicy.
func (p *Proxy) SetPolicy(policy *Policy) {
	if policy == nil {
		return
	}
	p.mu.Lock()
	if p.lastRuntimeSnap != nil {
		policy = NewPolicy(mergeRuntimeSnapshotIntoConfig(policy.Config(), *p.lastRuntimeSnap))
	}
	p.policy = policy
	p.mu.Unlock()
}

func mergeRuntimeSnapshotIntoConfig(cfg Config, snap RuntimePolicySnapshot) Config {
	gheHost := strings.TrimSpace(snap.CopilotEnterpriseHost)
	if gheHost == "" && snap.DeploymentSettings != nil {
		gheHost = strings.TrimSpace(snap.DeploymentSettings.CopilotEnterpriseHost)
	}
	if gheHost != "" {
		var domains []string
		seen := make(map[string]struct{})
		for _, part := range strings.Split(gheHost, ",") {
			d := normalizeHost(part)
			if d != "" && !isRawIPLiteral(d) {
				if _, ok := seen[d]; !ok {
					seen[d] = struct{}{}
					domains = append(domains, d)
				}
			}
		}
		if len(domains) > 0 {
			cfg.EnterpriseDomains = domains
		}
	}

	var blockAI *bool
	if snap.BlockThirdPartyAI != nil {
		blockAI = snap.BlockThirdPartyAI
	} else if snap.DeploymentSettings != nil && snap.DeploymentSettings.BlockThirdPartyAI != nil {
		blockAI = snap.DeploymentSettings.BlockThirdPartyAI
	}
	if blockAI != nil {
		v := *blockAI
		cfg.BlockThirdPartyAI = &v
	}

	rawGroups := snap.CopilotGroups
	if len(rawGroups) == 0 {
		rawGroups = snap.CopilotEntraGroups
	}
	if len(rawGroups) > 0 {
		seenG := make(map[string]struct{}, len(rawGroups))
		groups := make([]string, 0, len(rawGroups))
		for _, g := range rawGroups {
			t := strings.TrimSpace(g)
			if t != "" {
				if _, dup := seenG[strings.ToLower(t)]; !dup {
					seenG[strings.ToLower(t)] = struct{}{}
					groups = append(groups, t)
				}
			}
		}
		cfg.CopilotGroups = groups
	}
	return cfg
}

// ApplyRuntimePolicy hot-updates the Proxy's active egress Policy with Copilot enterprise
// domain(s), third-party AI blocking toggle, and Copilot group ACLs from che-lifecycle-controller.
func (p *Proxy) ApplyRuntimePolicy(snap RuntimePolicySnapshot) {
	p.mu.Lock()
	snapCopy := snap
	if snap.DeploymentSettings != nil {
		ds := *snap.DeploymentSettings
		snapCopy.DeploymentSettings = &ds
	}
	p.lastRuntimeSnap = &snapCopy
	var baseCfg Config
	if p.policy != nil {
		baseCfg = p.policy.Config()
	}
	p.policy = NewPolicy(mergeRuntimeSnapshotIntoConfig(baseCfg, snapCopy))
	p.mu.Unlock()
}

// SyncControlPlaneOnce fetches GET /v1/internal/runtime-policy from che-lifecycle-controller
// using X-Che-Internal-Token and applies it via ApplyRuntimePolicy.
func (p *Proxy) SyncControlPlaneOnce(ctx context.Context, lifecycleURL, internalToken string) error {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/v1/internal/runtime-policy", nil)
	if err != nil {
		return err
	}
	if tok := strings.TrimSpace(internalToken); tok != "" {
		req.Header.Set("X-Che-Internal-Token", tok)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("GET /v1/internal/runtime-policy returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var snap RuntimePolicySnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&snap); err != nil {
		return fmt.Errorf("decode runtime policy snapshot: %w", err)
	}
	p.ApplyRuntimePolicy(snap)
	return nil
}

// StartControlPlaneSync polls GET /v1/internal/runtime-policy on che-lifecycle-controller
// in the background until ctx is canceled, applying live Deployment Settings and Copilot ACLs.
func (p *Proxy) StartControlPlaneSync(ctx context.Context, lifecycleURL, internalToken string, interval time.Duration) {
	base := strings.TrimRight(strings.TrimSpace(lifecycleURL), "/")
	if base == "" {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	go func() {
		_ = p.SyncControlPlaneOnce(ctx, base, internalToken)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = p.SyncControlPlaneOnce(ctx, base, internalToken)
			}
		}
	}()
}

func (p *Proxy) currentPolicy() *Policy {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.policy
}

func (p *Proxy) expectedAdminToken() string {
	if p.adminToken != "" {
		return p.adminToken
	}
	if tok := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN")); tok != "" {
		return tok
	}
	return strings.TrimSpace(os.Getenv("COPILOT_PROXY_ADMIN_TOKEN"))
}

func (p *Proxy) authorizeAdminRequest(w http.ResponseWriter, r *http.Request) bool {
	expected := p.expectedAdminToken()
	if expected == "" {
		return true
	}
	candidate := strings.TrimSpace(r.Header.Get("X-Che-Internal-Token"))
	if candidate == "" {
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
			candidate = strings.TrimSpace(authHdr[7:])
		}
	}
	if candidate == "" || subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) != 1 {
		writeProxyJSONError(w, http.StatusUnauthorized, "unauthorized", "valid X-Che-Internal-Token or bearer token required")
		return false
	}
	return true
}

// AdminHandler serves only internal administrative & observability endpoints
// (/healthz, /readyz, /metrics, /v1/policy, /v1/pods, /v1/audit) for dedicated admin-port listeners.
func (p *Proxy) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.Handle("/metrics", p.metrics)
	mux.HandleFunc("/v1/policy", func(w http.ResponseWriter, r *http.Request) {
		if !p.authorizeAdminRequest(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(p.currentPolicy().Summary())
	})
	mux.HandleFunc("/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if !p.authorizeAdminRequest(w, r) {
			return
		}
		if memDir, ok := p.pods.(*MemoryPodDirectory); ok && memDir != nil {
			memDir.HandlePods(w, r)
			return
		}
		writeProxyJSONError(w, http.StatusNotFound, "pod_directory_disabled", "pod directory endpoint is not enabled")
	})
	mux.HandleFunc("/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		if !p.authorizeAdminRequest(w, r) {
			return
		}
		if p.auditHandler != nil {
			p.auditHandler(w, r)
			return
		}
		writeProxyJSONError(w, http.StatusNotFound, "audit_disabled", "audit endpoint is not enabled")
	})
	return mux
}

// ServeHTTP handles HTTP CONNECT tunnels, plain HTTP forward-proxy requests,
// and authenticated local health/admin endpoints.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if r.URL != nil && r.URL.IsAbs() {
		p.handleHTTPForward(w, r)
		return
	}

	switch r.URL.Path {
	case "/healthz", "/readyz":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	case "/metrics":
		p.metrics.ServeHTTP(w, r)
	case "/v1/policy":
		if !p.authorizeAdminRequest(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(p.currentPolicy().Summary())
	case "/v1/pods":
		if !p.authorizeAdminRequest(w, r) {
			return
		}
		if memDir, ok := p.pods.(*MemoryPodDirectory); ok && memDir != nil {
			memDir.HandlePods(w, r)
			return
		}
		writeProxyJSONError(w, http.StatusNotFound, "pod_directory_disabled", "pod directory endpoint is not enabled")
	case "/v1/audit":
		if !p.authorizeAdminRequest(w, r) {
			return
		}
		if p.auditHandler != nil {
			p.auditHandler(w, r)
			return
		}
		writeProxyJSONError(w, http.StatusNotFound, "audit_disabled", "audit endpoint is not enabled")
	default:
		writeProxyJSONError(w, http.StatusBadRequest, "proxy_request_required", "expected HTTP CONNECT or absolute proxy URL")
	}
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := parseHostPort(r.Host, 443)
	if err != nil {
		writeProxyJSONError(w, http.StatusBadRequest, "invalid_target", err.Error())
		return
	}

	sourceIP := clientIP(r.RemoteAddr)
	podID := p.lookupPod(sourceIP)

	allowed, reason := p.currentPolicy().Evaluate(host, port)
	if !allowed {
		p.metrics.IncCounter("che_copilot_egress_total", map[string]string{"decision": "denied", "host": host})
		p.emitAudit("copilot.egress.denied", "denied", reason, sourceIP, podID, host, port, http.MethodConnect)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":       "copilot_egress_denied",
			"target_host": host,
			"target_port": port,
			"reason":      reason,
		})
		return
	}

	upstreamAddr := net.JoinHostPort(host, strconv.Itoa(port))
	upstreamConn, err := p.dialContext(r.Context(), "tcp", upstreamAddr)
	if err != nil {
		if strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "forbidden") {
			p.metrics.IncCounter("che_copilot_egress_total", map[string]string{"decision": "denied", "host": host})
			p.emitAudit("copilot.egress.denied", "denied", err.Error(), sourceIP, podID, host, port, http.MethodConnect)
			writeProxyJSONError(w, http.StatusForbidden, "copilot_egress_denied", err.Error())
			return
		}
		p.metrics.IncCounter("che_copilot_egress_total", map[string]string{"decision": "error", "host": host})
		p.emitAudit("copilot.egress.error", "error", fmt.Sprintf("dial %s: %v", upstreamAddr, err), sourceIP, podID, host, port, http.MethodConnect)
		writeProxyJSONError(w, http.StatusBadGateway, "upstream_dial_failed", fmt.Sprintf("failed to connect to %s: %v", upstreamAddr, err))
		return
	}
	p.metrics.IncCounter("che_copilot_egress_total", map[string]string{"decision": "allowed", "host": host})

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		writeProxyJSONError(w, http.StatusInternalServerError, "hijack_unsupported", "response writer does not support hijacking")
		return
	}

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	p.emitAudit("copilot.egress.allowed", "allowed", reason, sourceIP, podID, host, port, http.MethodConnect)

	wrappedClient := &tunnelIdleConn{Conn: clientConn, idle: p.tunnelIdleTimeout}
	wrappedUpstream := &tunnelIdleConn{Conn: upstreamConn, idle: p.tunnelIdleTimeout}

	var clientReader io.Reader = wrappedClient
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(io.LimitReader(clientBuf.Reader, int64(clientBuf.Reader.Buffered())), wrappedClient)
	}

	tunnel(wrappedClient, clientReader, wrappedUpstream, clientConn, upstreamConn)
}

func (p *Proxy) handleHTTPForward(w http.ResponseWriter, r *http.Request) {
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	targetHost := r.URL.Host
	if targetHost == "" {
		targetHost = r.Host
	}
	host, port, err := parseHostPort(targetHost, defaultPort)
	if err != nil {
		writeProxyJSONError(w, http.StatusBadRequest, "invalid_target", err.Error())
		return
	}

	sourceIP := clientIP(r.RemoteAddr)
	podID := p.lookupPod(sourceIP)

	allowed, reason := p.currentPolicy().Evaluate(host, port)
	if !allowed {
		p.emitAudit("copilot.egress.denied", "denied", reason, sourceIP, podID, host, port, r.Method)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":       "copilot_egress_denied",
			"target_host": host,
			"target_port": port,
			"reason":      reason,
		})
		return
	}

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := p.httpClient.Do(outReq)
	if err != nil {
		if strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "forbidden") {
			p.emitAudit("copilot.egress.denied", "denied", err.Error(), sourceIP, podID, host, port, r.Method)
			writeProxyJSONError(w, http.StatusForbidden, "copilot_egress_denied", err.Error())
			return
		}
		p.emitAudit("copilot.egress.error", "error", fmt.Sprintf("forward %s: %v", r.URL.String(), err), sourceIP, podID, host, port, r.Method)
		writeProxyJSONError(w, http.StatusBadGateway, "upstream_request_failed", err.Error())
		return
	}
	defer resp.Body.Close()

	p.emitAudit("copilot.egress.allowed", "allowed", reason, sourceIP, podID, host, port, r.Method)

	stripHopByHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	stripHopByHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

type tunnelIdleConn struct {
	net.Conn
	idle time.Duration
}

func (c *tunnelIdleConn) Read(b []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(b)
}

func (c *tunnelIdleConn) Write(b []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Write(b)
}

var copilotTunnelBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func tuneProxyTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}

func tunnel(clientWrapped net.Conn, clientReader io.Reader, upstreamWrapped net.Conn, rawClient, rawUpstream net.Conn) {
	defer rawClient.Close()
	defer rawUpstream.Close()
	tuneProxyTCP(rawClient)
	tuneProxyTCP(rawUpstream)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bufPtr := copilotTunnelBufPool.Get().(*[]byte)
		defer copilotTunnelBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(upstreamWrapped, clientReader, *bufPtr)
		closeWrite(rawUpstream)
	}()

	go func() {
		defer wg.Done()
		bufPtr := copilotTunnelBufPool.Get().(*[]byte)
		defer copilotTunnelBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(clientWrapped, upstreamWrapped, *bufPtr)
		closeWrite(rawClient)
	}()

	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (p *Proxy) lookupPod(ip string) PodIdentity {
	if p.pods == nil || ip == "" {
		return PodIdentity{}
	}
	id, _ := p.pods.Lookup(ip)
	return id
}

func (p *Proxy) emitAudit(action, outcome, reason, sourceIP string, pod PodIdentity, targetHost string, targetPort int, method string) {
	if p.audit == nil {
		return
	}
	_ = p.audit.Record(audit.Event{
		Action:    action,
		Actor:     pod.Actor,
		Groups:    pod.Groups,
		Workspace: pod.Workspace,
		Namespace: pod.Namespace,
		SourceIP:  sourceIP,
		Outcome:   outcome,
		Reason:    reason,
		Details: map[string]any{
			"target_host": targetHost,
			"target_port": targetPort,
			"method":      method,
		},
	})
}

func parseHostPort(hostPort string, defaultPort int) (string, int, error) {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return "", 0, fmt.Errorf("empty target authority")
	}
	if strings.Contains(hp, ":") {
		host, portStr, err := net.SplitHostPort(hp)
		if err == nil {
			port, pErr := strconv.Atoi(portStr)
			if pErr != nil || port <= 0 || port > 65535 {
				return "", 0, fmt.Errorf("invalid port %q", portStr)
			}
			return normalizeHost(host), port, nil
		}
	}
	return normalizeHost(hp), defaultPort, nil
}

func clientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// stripHopByHopHeaders removes dynamic hop-by-hop headers listed in `Connection:`
// BEFORE removing `Connection` itself and the standard RFC 7230 §6.1 / RFC 9110 §7.6.1 headers.
func stripHopByHopHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, connVal := range h.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if field := strings.TrimSpace(tok); field != "" {
				h.Del(field)
			}
		}
	}
	for _, key := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"TE",
		"Trailer",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	} {
		h.Del(key)
	}
}

func writeProxyJSONError(w http.ResponseWriter, status int, code, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":  code,
		"reason": reason,
	})
}
