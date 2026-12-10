// SPDX-License-Identifier: EPL-2.0

package podsync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/copilotproxy"
)

func TestExtractRoutableIPv4_CalicoAndMultus(t *testing.T) {
	calicoPod := K8sPod{
		Status: K8sPodStatus{Phase: "Running", PodIP: "10.220.42.17"},
	}
	if got := ExtractRoutableIPv4(calicoPod, ""); got != "10.220.42.17" {
		t.Fatalf("expected Calico IP 10.220.42.17, got %q", got)
	}

	multusPod := K8sPod{
		Metadata: K8sObjectMeta{
			Annotations: map[string]string{
				AnnotationMultusNetworkStatus: `[
					{"name":"calico","interface":"eth0","ips":["10.1.50.8"],"default":true},
					{"name":"che-extensions/corp-vlan-routable","interface":"net1","ips":["192.168.120.44"]}
				]`,
			},
		},
		Status: K8sPodStatus{Phase: "Running", PodIP: "10.1.50.8"},
	}
	if got := ExtractRoutableIPv4(multusPod, "corp-vlan-routable"); got != "192.168.120.44" {
		t.Fatalf("expected Multus IP 192.168.120.44, got %q", got)
	}
}

func TestSyncOnce_EndToEndWithK8sRESTAndCopilotProxyDirectory(t *testing.T) {
	var (
		mu              sync.Mutex
		patchedAnns     = map[string]map[string]string{}
		patchCount      int
		cmHosts         string
		cmUpsertCount   int
		cmExists        bool
	)

	fakeK8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/pods":
			_ = json.NewEncoder(w).Encode(podListResponse{
				Items: []K8sPod{
					{
						Metadata: K8sObjectMeta{
							Name:      "workspace-abc-pod",
							Namespace: "alice-che",
							Labels: map[string]string{
								LabelDevWorkspaceID:   "workspaceabc",
								LabelDevWorkspaceName: "java-api-dev",
								LabelCreator:          "alice",
							},
							Annotations: map[string]string{
								AnnotationOwnerUPN: "alice@corp.example",
							},
						},
						Status: K8sPodStatus{Phase: "Running", PodIP: "10.220.42.17"},
					},
					{
						Metadata: K8sObjectMeta{
							Name:      "workspace-pending-pod",
							Namespace: "bob-che",
							Labels: map[string]string{
								LabelDevWorkspaceID:   "workspacebob",
								LabelDevWorkspaceName: "pending-ws",
							},
						},
						Status: K8sPodStatus{Phase: "Pending", PodIP: ""},
					},
				},
			})
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/apis/workspace.devfile.io/v1alpha2/namespaces/"):
			var body struct {
				Metadata struct {
					Annotations map[string]string `json:"annotations"`
				} `json:"metadata"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			patchedAnns[r.URL.Path] = body.Metadata.Annotations
			patchCount++
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/namespaces/che-extensions/configmaps/che-ws-dns-hosts":
			if !cmExists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			var cm struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&cm)
			cmHosts = cm.Data["workspace.hosts"]
			cmUpsertCount++
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/namespaces/che-extensions/configmaps":
			var cm struct {
				Data map[string]string `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&cm)
			cmHosts = cm.Data["workspace.hosts"]
			cmExists = true
			cmUpsertCount++
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeK8s.Close()

	// Wire real copilotproxy MemoryPodDirectory HTTP endpoint!
	podDir := copilotproxy.NewMemoryPodDirectory()
	proxyPolicy := copilotproxy.NewPolicy(copilotproxy.Config{})
	proxy := copilotproxy.NewProxy(proxyPolicy, copilotproxy.WithPodDirectory(podDir))
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	k8sClient, err := NewK8sRESTClient(fakeK8s.URL, "test-token", fakeK8s.Client())
	if err != nil {
		t.Fatalf("new K8sRESTClient: %v", err)
	}

	syncer, err := NewSyncer(Config{
		Cluster:         k8sClient,
		CopilotProxyURL: proxySrv.URL,
		HTTPClient:      proxySrv.Client(),
		SSHDomain:       "ws.che.corp",
		SSHPort:         2222,
		SSHUser:         "dev",
		DNSNamespace:    "che-extensions",
		DNSConfigMap:    "che-ws-dns-hosts",
	})
	if err != nil {
		t.Fatalf("new Syncer: %v", err)
	}

	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce #1 failed: %v", err)
	}

	// Verify DevWorkspace SSH annotations patched for elazzi/che-dashboard!
	mu.Lock()
	anns := patchedAnns["/apis/workspace.devfile.io/v1alpha2/namespaces/alice-che/devworkspaces/java-api-dev"]
	gotPatchCount := patchCount
	gotHosts := cmHosts
	gotCMCount := cmUpsertCount
	mu.Unlock()

	if anns[AnnotationSSHHost] != "java-api-dev.alice.ws.che.corp" || anns[AnnotationSSHIP] != "10.220.42.17" || anns[AnnotationSSHEnabled] != "true" {
		t.Fatalf("unexpected DevWorkspace SSH annotations: %+v", anns)
	}
	if !strings.Contains(gotHosts, "10.220.42.17 java-api-dev.alice.ws.che.corp") {
		t.Fatalf("expected CoreDNS hosts entry, got:\n%s", gotHosts)
	}

	// Verify live copilotproxy PodDirectory updated!
	id, ok := podDir.Lookup("10.220.42.17")
	if !ok || id.Workspace != "java-api-dev" || id.Actor != "alice@corp.example" {
		t.Fatalf("expected pod directory entry for 10.220.42.17, got ok=%v id=%+v", ok, id)
	}

	// Second SyncOnce with identical state should be 100% idempotent (0 extra K8s writes).
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce #2 failed: %v", err)
	}
	mu.Lock()
	if patchCount != gotPatchCount || cmUpsertCount != gotCMCount {
		mu.Unlock()
		t.Fatalf("expected idempotent sync (no redundant writes), patchCount=%d->%d cmCount=%d->%d", gotPatchCount, patchCount, gotCMCount, cmUpsertCount)
	}
	mu.Unlock()
}
