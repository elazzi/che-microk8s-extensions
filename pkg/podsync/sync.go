// SPDX-License-Identifier: EPL-2.0

package podsync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/copilotproxy"
	"github.com/elazzi/che-microk8s-extensions/pkg/metrics"
)

const (
	LabelDevWorkspaceID   = "controller.devfile.io/devworkspace_id"
	LabelDevWorkspaceName = "controller.devfile.io/devworkspace_name"
	LabelCreator          = "controller.devfile.io/creator"

	AnnotationMultusNetworkStatus = "k8s.v1.cni.cncf.io/network-status"
	AnnotationOwnerUPN            = "rbac.che.eclipse.org/owner-upn"
	AnnotationSSHHost             = "ssh.che.eclipse.org/host"
	AnnotationSSHIP               = "ssh.che.eclipse.org/ip"
	AnnotationSSHPort             = "ssh.che.eclipse.org/port"
	AnnotationSSHUser             = "ssh.che.eclipse.org/user"
	AnnotationSSHEnabled          = "ssh.che.eclipse.org/enabled"
)

// K8sPod is the minimal Kubernetes Pod representation required for routable IPv4 sync.
type K8sPod struct {
	Metadata K8sObjectMeta `json:"metadata"`
	Status   K8sPodStatus  `json:"status"`
}

// K8sObjectMeta holds standard Kubernetes object metadata fields.
type K8sObjectMeta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// K8sPodStatus holds minimal Pod status fields.
type K8sPodStatus struct {
	Phase string `json:"phase"`
	PodIP string `json:"podIP"`
}

type multusNetworkStatus struct {
	Name      string   `json:"name"`
	Interface string   `json:"interface"`
	IPs       []string `json:"ips"`
	Default   bool     `json:"default"`
}

// WorkspaceRecord captures a synced workspace pod's routable IPv4, DNS, and attribution state.
type WorkspaceRecord struct {
	Workspace string `json:"workspace"`
	Namespace string `json:"namespace"`
	Actor     string `json:"actor"`
	IP        string `json:"ip"`
	SSHHost   string `json:"ssh_host"`
	SSHPort   int    `json:"ssh_port"`
	SSHUser   string `json:"ssh_user"`
}

// ClusterClient abstracts Kubernetes API calls for testability.
type ClusterClient interface {
	ListDevWorkspacePods(ctx context.Context) ([]K8sPod, error)
	PatchDevWorkspaceAnnotations(ctx context.Context, namespace, name string, annotations map[string]string) error
	UpsertHostsConfigMap(ctx context.Context, namespace, name, hostsContent string) error
}

// Config configures the Pod-IP, SSH annotation, CoreDNS, and Copilot proxy directory Syncer.
type Config struct {
	Cluster         ClusterClient
	CopilotProxyURL string
	HTTPClient      *http.Client
	SSHDomain       string
	SSHPort         int
	SSHUser         string
	MultusNetwork   string
	DNSNamespace    string
	DNSConfigMap    string
	SyncInterval    time.Duration
	Logger          *log.Logger
	Clock           func() time.Time
}

// SyncState is exposed via GET /v1/state for observability.
type SyncState struct {
	LastSyncAt   time.Time         `json:"last_sync_at"`
	Workspaces   []WorkspaceRecord `json:"workspaces"`
	HostsContent string            `json:"hosts_content"`
	LastError    string            `json:"last_error,omitempty"`
}

// Syncer watches DevWorkspace pods and synchronizes routable IPv4 addresses into:
//  1. DevWorkspace annotations (ssh.che.eclipse.org/*) for elazzi/che-dashboard Native Windows VS Code links
//  2. che-copilot-egress-proxy /v1/pods directory for SIEM audit attribution
//  3. CoreDNS hosts ConfigMap for internal <ws>.<user>.<sshDomain> resolution
type Syncer struct {
	cfg    Config
	client *http.Client
	logger *log.Logger
	clock  func() time.Time

	mu                 sync.RWMutex
	lastAppliedAnn     map[string]string // ns/name -> serialized target annotations
	lastHostsContent   string
	lastProxyPayload   string
	state              SyncState
}

// NewSyncer creates a new Syncer.
func NewSyncer(cfg Config) (*Syncer, error) {
	if cfg.Cluster == nil {
		return nil, fmt.Errorf("cluster client is required")
	}
	if cfg.SSHPort <= 0 {
		cfg.SSHPort = 2222
	}
	if strings.TrimSpace(cfg.SSHUser) == "" {
		cfg.SSHUser = "dev"
	}
	if cfg.SyncInterval <= 0 {
		cfg.SyncInterval = 10 * time.Second
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Syncer{
		cfg:            cfg,
		client:         httpClient,
		logger:         logger,
		clock:          clock,
		lastAppliedAnn: make(map[string]string),
	}, nil
}

// ExtractRoutableIPv4 extracts the workspace pod's routable IPv4 address from either
// a named Multus secondary interface (when multusNetwork != "") or status.podIP (Calico/Cilium BGP).
func ExtractRoutableIPv4(pod K8sPod, multusNetwork string) string {
	multusNetwork = strings.TrimSpace(multusNetwork)
	if multusNetwork != "" {
		raw := strings.TrimSpace(pod.Metadata.Annotations[AnnotationMultusNetworkStatus])
		if raw != "" {
			var statuses []multusNetworkStatus
			if err := json.Unmarshal([]byte(raw), &statuses); err == nil {
				for _, st := range statuses {
					if matchesMultusName(st.Name, multusNetwork) || st.Interface == multusNetwork {
						for _, ipStr := range st.IPs {
							if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil && ip.To4() != nil {
								return ip.String()
							}
						}
					}
				}
			}
		}
		return ""
	}
	if ip := net.ParseIP(strings.TrimSpace(pod.Status.PodIP)); ip != nil && ip.To4() != nil {
		return ip.String()
	}
	return ""
}

func matchesMultusName(actual, target string) bool {
	if actual == target {
		return true
	}
	// Handle "namespace/name" vs bare "name"
	if idx := strings.LastIndex(actual, "/"); idx >= 0 && actual[idx+1:] == target {
		return true
	}
	return false
}

// BuildWorkspaceDNS returns <workspace>.<user>.<sshDomain> when sshDomain is configured,
// or returns fallbackIP when sshDomain is empty.
func BuildWorkspaceDNS(workspace, namespace, sshDomain, fallbackIP string) string {
	domain := strings.Trim(strings.TrimSpace(sshDomain), ".")
	if domain == "" {
		return fallbackIP
	}
	userSeg := strings.TrimSuffix(strings.TrimSpace(namespace), "-che")
	userSeg = sanitizeDNSLabel(userSeg)
	wsSeg := sanitizeDNSLabel(workspace)
	if userSeg == "" {
		return fmt.Sprintf("%s.%s", wsSeg, domain)
	}
	return fmt.Sprintf("%s.%s.%s", wsSeg, userSeg, domain)
}

func sanitizeDNSLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// SyncOnce performs one full reconciliation pass across all running DevWorkspace pods.
func (s *Syncer) SyncOnce(ctx context.Context) error {
	pods, err := s.cfg.Cluster.ListDevWorkspacePods(ctx)
	if err != nil {
		s.recordError(err)
		return fmt.Errorf("list DevWorkspace pods: %w", err)
	}

	records := make([]WorkspaceRecord, 0, len(pods))
	identities := make([]copilotproxy.PodIdentity, 0, len(pods))
	seenKeys := make(map[string]struct{}, len(pods))
	var firstErr error

	for _, pod := range pods {
		if !strings.EqualFold(pod.Status.Phase, "Running") {
			continue
		}
		wsName := strings.TrimSpace(pod.Metadata.Labels[LabelDevWorkspaceName])
		if wsName == "" {
			continue
		}
		ip := ExtractRoutableIPv4(pod, s.cfg.MultusNetwork)
		if ip == "" {
			continue
		}

		actor := strings.TrimSpace(pod.Metadata.Annotations[AnnotationOwnerUPN])
		if actor == "" {
			actor = strings.TrimSpace(pod.Metadata.Labels[LabelCreator])
		}
		if actor == "" {
			actor = strings.TrimSuffix(pod.Metadata.Namespace, "-che")
		}

		sshHost := BuildWorkspaceDNS(wsName, pod.Metadata.Namespace, s.cfg.SSHDomain, ip)
		rec := WorkspaceRecord{
			Workspace: wsName,
			Namespace: pod.Metadata.Namespace,
			Actor:     actor,
			IP:        ip,
			SSHHost:   sshHost,
			SSHPort:   s.cfg.SSHPort,
			SSHUser:   s.cfg.SSHUser,
		}
		records = append(records, rec)
		identities = append(identities, copilotproxy.PodIdentity{
			IP:        ip,
			Workspace: wsName,
			Namespace: pod.Metadata.Namespace,
			Actor:     actor,
		})

		key := pod.Metadata.Namespace + "/" + wsName
		seenKeys[key] = struct{}{}

		anns := map[string]string{
			AnnotationSSHHost:    sshHost,
			AnnotationSSHIP:      ip,
			AnnotationSSHPort:    strconv.Itoa(s.cfg.SSHPort),
			AnnotationSSHUser:    s.cfg.SSHUser,
			AnnotationSSHEnabled: "true",
		}
		fingerprint := fmt.Sprintf("%s|%s|%d|%s", sshHost, ip, s.cfg.SSHPort, s.cfg.SSHUser)
		s.mu.RLock()
		prev := s.lastAppliedAnn[key]
		s.mu.RUnlock()

		if prev != fingerprint {
			if err := s.cfg.Cluster.PatchDevWorkspaceAnnotations(ctx, pod.Metadata.Namespace, wsName, anns); err != nil {
				s.logger.Printf("pod-sync: patch DevWorkspace %s annotations failed: %v", key, err)
				if firstErr == nil {
					firstErr = err
				}
			} else {
				s.mu.Lock()
				s.lastAppliedAnn[key] = fingerprint
				s.mu.Unlock()
			}
		}
	}

	// Prune stopped workspaces from cache so restarts re-apply fresh pod IPs.
	s.mu.Lock()
	for k := range s.lastAppliedAnn {
		if _, ok := seenKeys[k]; !ok {
			delete(s.lastAppliedAnn, k)
		}
	}
	s.mu.Unlock()

	sort.Slice(records, func(i, j int) bool {
		if records[i].Namespace != records[j].Namespace {
			return records[i].Namespace < records[j].Namespace
		}
		return records[i].Workspace < records[j].Workspace
	})
	sort.Slice(identities, func(i, j int) bool {
		return identities[i].IP < identities[j].IP
	})

	// Push live Pod-IP directory to che-copilot-egress-proxy (if configured).
	if base := strings.TrimRight(strings.TrimSpace(s.cfg.CopilotProxyURL), "/"); base != "" {
		payloadBytes, _ := json.Marshal(identities)
		payloadStr := string(payloadBytes)
		s.mu.RLock()
		prevProxy := s.lastProxyPayload
		s.mu.RUnlock()

		if payloadStr != prevProxy {
			if err := s.pushPodDirectory(ctx, base+"/v1/pods", payloadBytes); err != nil {
				s.logger.Printf("pod-sync: push pod directory to %s failed: %v", base, err)
				if firstErr == nil {
					firstErr = err
				}
			} else {
				s.mu.Lock()
				s.lastProxyPayload = payloadStr
				s.mu.Unlock()
			}
		}
	}

	// Render deterministic CoreDNS hosts file & upsert ConfigMap (if configured).
	hostsContent := renderHostsFile(records, s.cfg.SSHDomain)
	if strings.TrimSpace(s.cfg.DNSNamespace) != "" && strings.TrimSpace(s.cfg.DNSConfigMap) != "" {
		s.mu.RLock()
		prevHosts := s.lastHostsContent
		s.mu.RUnlock()
		if hostsContent != prevHosts {
			if err := s.cfg.Cluster.UpsertHostsConfigMap(ctx, s.cfg.DNSNamespace, s.cfg.DNSConfigMap, hostsContent); err != nil {
				s.logger.Printf("pod-sync: upsert CoreDNS hosts ConfigMap %s/%s failed: %v", s.cfg.DNSNamespace, s.cfg.DNSConfigMap, err)
				if firstErr == nil {
					firstErr = err
				}
			} else {
				s.mu.Lock()
				s.lastHostsContent = hostsContent
				s.mu.Unlock()
			}
		}
	}

	s.mu.Lock()
	s.state = SyncState{
		LastSyncAt:   s.clock().UTC(),
		Workspaces:   records,
		HostsContent: hostsContent,
	}
	if firstErr != nil {
		s.state.LastError = firstErr.Error()
	}
	s.mu.Unlock()

	return firstErr
}

func renderHostsFile(records []WorkspaceRecord, sshDomain string) string {
	var b strings.Builder
	b.WriteString("# Managed by che-pod-sync (Eclipse Che MicroK8s Extensions)\n")
	if strings.TrimSpace(sshDomain) == "" {
		return b.String()
	}
	for _, r := range records {
		if r.IP != "" && r.SSHHost != "" && r.SSHHost != r.IP {
			fmt.Fprintf(&b, "%s %s\n", r.IP, r.SSHHost)
		}
	}
	return b.String()
}

func (s *Syncer) pushPodDirectory(ctx context.Context, endpoint string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("PUT %s returned %d: %s", endpoint, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (s *Syncer) recordError(err error) {
	s.mu.Lock()
	s.state.LastSyncAt = s.clock().UTC()
	s.state.LastError = err.Error()
	s.mu.Unlock()
}

// Run loops SyncOnce on SyncInterval until ctx is cancelled.
func (s *Syncer) Run(ctx context.Context) {
	if err := s.SyncOnce(ctx); err != nil {
		s.logger.Printf("pod-sync: initial sync error: %v", err)
	}
	ticker := time.NewTicker(s.cfg.SyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.SyncOnce(ctx); err != nil {
				s.logger.Printf("pod-sync: periodic sync error: %v", err)
			}
		}
	}
}

// State returns a snapshot of the latest sync state.
func (s *Syncer) State() SyncState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.state
	out.Workspaces = append([]WorkspaceRecord(nil), s.state.Workspaces...)
	return out
}

// HTTPHandler serves /healthz, /readyz, and /v1/state.
func (s *Syncer) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/v1/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.State())
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		st := s.State()
		reg := metrics.NewRegistry()
		reg.RegisterHelp("che_podsync_workspaces_synced", "gauge", "Number of running DevWorkspace pods currently synced with routable IPv4.")
		reg.SetGauge("che_podsync_workspaces_synced", nil, float64(len(st.Workspaces)))
		reg.ServeHTTP(w, r)
	})
	return mux
}
