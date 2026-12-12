// SPDX-License-Identifier: EPL-2.0

package copilotproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/metrics"
)

// DialFunc dials an upstream TCP endpoint for allowed proxy tunnels.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Proxy is an L7 HTTP/HTTPS CONNECT forward proxy enforcing a strict
// GitHub Copilot Enterprise-only allowlist with per-connection SIEM audit logging.
type Proxy struct {
	mu           sync.RWMutex
	policy       *Policy
	pods         PodDirectory
	audit        audit.Recorder
	auditHandler http.HandlerFunc
	metrics      *metrics.Registry
	dialContext  DialFunc
	httpClient   *http.Client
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
		}
	}
}

// NewProxy constructs a new L7 GitHub Copilot Enterprise egress Proxy.
func NewProxy(policy *Policy, opts ...Option) *Proxy {
	defaultDialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	reg := metrics.NewRegistry()
	reg.RegisterHelp("che_copilot_egress_total", "counter", "Total GitHub Copilot Enterprise egress proxy decisions by outcome and target host.")
	p := &Proxy{
		policy:      policy,
		metrics:     reg,
		dialContext: defaultDialer.DialContext,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	p.httpClient = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: p.dialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return p
}

// SetPolicy atomically swaps the active egress Policy (e.g. on ConfigMap reload).
func (p *Proxy) SetPolicy(policy *Policy) {
	if policy == nil {
		return
	}
	p.mu.Lock()
	p.policy = policy
	p.mu.Unlock()
}

func (p *Proxy) currentPolicy() *Policy {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.policy
}

// ServeHTTP handles HTTP CONNECT tunnels, plain HTTP forward-proxy requests,
// and local health/admin endpoints.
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
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(p.currentPolicy().Summary())
	case "/v1/pods":
		if memDir, ok := p.pods.(*MemoryPodDirectory); ok && memDir != nil {
			memDir.HandlePods(w, r)
			return
		}
		writeProxyJSONError(w, http.StatusNotFound, "pod_directory_disabled", "pod directory endpoint is not enabled")
	case "/v1/audit":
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

	// Flush any already-buffered bytes from the client before starting raw copies.
	var clientReader io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(clientBuf.Reader, clientConn)
	}

	tunnel(clientConn, clientReader, upstreamConn)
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
		p.emitAudit("copilot.egress.error", "error", fmt.Sprintf("forward %s: %v", r.URL.String(), err), sourceIP, podID, host, port, r.Method)
		writeProxyJSONError(w, http.StatusBadGateway, "upstream_request_failed", err.Error())
		return
	}
	defer resp.Body.Close()

	p.emitAudit("copilot.egress.allowed", "allowed", reason, sourceIP, podID, host, port, r.Method)

	copyHeaders(w.Header(), resp.Header)
	stripHopByHopHeaders(w.Header())
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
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

func tunnel(clientConn net.Conn, clientReader io.Reader, upstreamConn net.Conn) {
	defer clientConn.Close()
	defer upstreamConn.Close()
	tuneProxyTCP(clientConn)
	tuneProxyTCP(upstreamConn)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bufPtr := copilotTunnelBufPool.Get().(*[]byte)
		defer copilotTunnelBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(upstreamConn, clientReader, *bufPtr)
		closeWrite(upstreamConn)
	}()

	go func() {
		defer wg.Done()
		bufPtr := copilotTunnelBufPool.Get().(*[]byte)
		defer copilotTunnelBufPool.Put(bufPtr)
		_, _ = io.CopyBuffer(clientConn, upstreamConn, *bufPtr)
		closeWrite(clientConn)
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

func stripHopByHopHeaders(h http.Header) {
	for _, key := range []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Proxy-Connection",
		"TE",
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
