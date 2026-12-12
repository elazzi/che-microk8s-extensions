// SPDX-License-Identifier: EPL-2.0

package podsync

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type errClusterClient struct {
	failList   bool
	failPatch  bool
	failUpsert bool
	pods       []K8sPod
}

func (e *errClusterClient) ListDevWorkspacePods(_ context.Context) ([]K8sPod, error) {
	if e.failList {
		return nil, errors.New("k8s list failed")
	}
	return e.pods, nil
}

func (e *errClusterClient) PatchDevWorkspaceAnnotations(_ context.Context, _, _ string, _ map[string]string) error {
	if e.failPatch {
		return errors.New("patch failed")
	}
	return nil
}

func (e *errClusterClient) UpsertHostsConfigMap(_ context.Context, _, _, _ string) error {
	if e.failUpsert {
		return errors.New("configmap upsert failed")
	}
	return nil
}

func TestPodSync_HTTPHandlerRunErrorPathsAndK8sRESTClient(t *testing.T) {
	if _, err := NewSyncer(Config{}); err == nil {
		t.Fatal("expected error when Cluster client is nil")
	}

	// Failing proxy endpoint to test pushPodDirectory non-2xx error handling
	badProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "proxy down", http.StatusServiceUnavailable)
	}))
	defer badProxy.Close()

	cc := &errClusterClient{
		failList: true,
		pods: []K8sPod{
			{
				Metadata: K8sObjectMeta{
					Name:      "pod-1",
					Namespace: "alice-che",
					Labels:    map[string]string{LabelDevWorkspaceName: "ws-alpha", LabelCreator: "alice"},
				},
				Status: K8sPodStatus{Phase: "Running", PodIP: "10.50.20.15"},
			},
		},
	}

	syncer, err := NewSyncer(Config{
		Cluster:         cc,
		CopilotProxyURL: badProxy.URL,
		SSHDomain:       "ws.che.internal",
		DNSNamespace:    "kube-system",
		DNSConfigMap:    "che-ws-dns-hosts",
		SyncInterval:    15 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSyncer: %v", err)
	}

	// 1. Initial SyncOnce records list error into State().LastError
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected list error from SyncOnce")
	}
	if st := syncer.State(); !strings.Contains(st.LastError, "k8s list failed") {
		t.Fatalf("expected recorded LastError, got %+v", st)
	}

	// 2. Patch + ConfigMap + Proxy push errors recorded while still populating State().Workspaces
	cc.failList = false
	cc.failPatch = true
	cc.failUpsert = true
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected patch/upsert/proxy error from SyncOnce")
	}

	// 3. Run(ctx) loop executes and stops cleanly on context cancel
	cc.failPatch = false
	cc.failUpsert = false
	syncer.cfg.CopilotProxyURL = ""
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		syncer.Run(runCtx)
		close(done)
	}()
	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done

	// 4. HTTPHandler endpoints (/healthz, /readyz, /v1/state, /metrics)
	h := syncer.HTTPHandler()
	for _, path := range []string{"/healthz", "/readyz", "/v1/state", "/metrics"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", path, rec.Code)
		}
		if path == "/metrics" && !strings.Contains(rec.Body.String(), "che_podsync_workspaces_synced 1") {
			t.Fatalf("expected che_podsync_workspaces_synced 1 in /metrics, got %s", rec.Body.String())
		}
	}

	// Helper edge cases
	if got := BuildWorkspaceDNS("ws_1", "-che", "che.corp", "10.0.0.1"); got != "ws-1.che.corp" {
		t.Fatalf("unexpected DNS without user segment: %q", got)
	}
	if got := BuildWorkspaceDNS("ws-1", "alice-che", "", "10.0.0.1"); got != "10.0.0.1" {
		t.Fatalf("expected fallback IP when sshDomain empty, got %q", got)
	}
	multusPod := K8sPod{
		Metadata: K8sObjectMeta{
			Annotations: map[string]string{
				AnnotationMultusNetworkStatus: `[{"name":"che-system/routable-net","interface":"net1","ips":["fe80::1","10.50.30.9"]}]`,
			},
		},
	}
	if ip := ExtractRoutableIPv4(multusPod, "routable-net"); ip != "10.50.30.9" {
		t.Fatalf("expected Multus namespace/name match 10.50.30.9, got %q", ip)
	}

	// 5. K8sRESTClient unit tests against httptest Kubernetes API server
	if _, err := NewK8sRESTClient("", "", nil); err == nil {
		t.Fatal("expected error for empty K8s baseURL")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := NewInClusterK8sClient(); err == nil {
		t.Fatal("expected error when in-cluster env vars are unset")
	}

	var cmExists atomic.Bool
	var failK8s atomic.Bool
	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k8s-tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if failK8s.Load() {
			http.Error(w, "apiserver boom", http.StatusInternalServerError)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"items": []K8sPod{{Metadata: K8sObjectMeta{Name: "p1", Namespace: "alice-che"}, Status: K8sPodStatus{Phase: "Running", PodIP: "10.1.1.2"}}},
			})
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/devworkspaces/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/configmaps/"):
			if !cmExists.Load() {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/configmaps"):
			cmExists.Store(true)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer k8sSrv.Close()

	kc, err := NewK8sRESTClient(k8sSrv.URL, "k8s-tok", nil)
	if err != nil {
		t.Fatalf("NewK8sRESTClient: %v", err)
	}
	pods, err := kc.ListDevWorkspacePods(context.Background())
	if err != nil || len(pods) != 1 {
		t.Fatalf("ListDevWorkspacePods: pods=%+v err=%v", pods, err)
	}
	if err := kc.PatchDevWorkspaceAnnotations(context.Background(), "alice-che", "ws-1", map[string]string{"a": "b"}); err != nil {
		t.Fatalf("PatchDevWorkspaceAnnotations: %v", err)
	}
	// First UpsertHostsConfigMap gets PUT 404 -> falls back to POST 201; second gets PUT 200!
	if err := kc.UpsertHostsConfigMap(context.Background(), "kube-system", "che-hosts", "10.1.1.2 ws.che"); err != nil {
		t.Fatalf("UpsertHostsConfigMap create fallback: %v", err)
	}
	if err := kc.UpsertHostsConfigMap(context.Background(), "kube-system", "che-hosts", "10.1.1.3 ws.che"); err != nil {
		t.Fatalf("UpsertHostsConfigMap update: %v", err)
	}
	failK8s.Store(true)
	if _, err := kc.ListDevWorkspacePods(context.Background()); err == nil {
		t.Fatal("expected error on ListDevWorkspacePods 500")
	}
	if err := kc.PatchDevWorkspaceAnnotations(context.Background(), "alice-che", "ws-1", nil); err == nil {
		t.Fatal("expected error on PatchDevWorkspaceAnnotations 500")
	}
	if err := kc.UpsertHostsConfigMap(context.Background(), "kube-system", "che-hosts", ""); err == nil {
		t.Fatal("expected error on UpsertHostsConfigMap 500")
	}
}
