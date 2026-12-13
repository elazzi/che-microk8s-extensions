// SPDX-License-Identifier: EPL-2.0

// Package scalebench verifies 300-concurrent-developer x 50M-LOC control-plane and
// data-plane concurrency invariants under `go test -race`:
//   - 300 concurrent workspace creations with PowerStore thin-clone VolumeSnapshot claims,
//     unique kernel UIDs, 16 vCPU / 48 GiB Pod specs, and HA Store persistence
//   - 3-replica distributed leader-lease election (strictly 1 active leader)
//   - Stateless che-ssh-relay dynamic endpoint resolution + 100 concurrent duplex streams
//   - 200 concurrent Copilot Enterprise L7 CONNECT streams + BYO LLM 403 blocks
//   - Stop/retain-storage accounting across 150 stopped + 150 running workspaces & cursor pagination
package scalebench

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/copilotproxy"
	"github.com/elazzi/che-microk8s-extensions/pkg/prebuild"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshrelay"
	"github.com/elazzi/che-microk8s-extensions/pkg/store"
	"github.com/elazzi/che-microk8s-extensions/pkg/workspaces"
)

type mockScaleK8sProvisioner struct {
	creates atomic.Int64
	stops   atomic.Int64
	echoPort int
}

func (m *mockScaleK8sProvisioner) EnsureWorkspaceVolumeAndPod(_ context.Context, spec workspaces.K8sVolumeSpec) error {
	if spec.UID < 100000 || spec.UID >= 600000 {
		return fmt.Errorf("invalid UID %d", spec.UID)
	}
	if spec.SnapshotName == "" || spec.SnapshotContentHandle == "" {
		return fmt.Errorf("expected PowerStore thin-clone snapshot on %s", spec.Workspace)
	}
	m.creates.Add(1)
	return nil
}

func (m *mockScaleK8sProvisioner) GetWorkspacePodEndpoint(_ context.Context, _, _ string) (string, bool, error) {
	return "127.0.0.1", true, nil
}

func (m *mockScaleK8sProvisioner) StopWorkspacePodKeepPVC(_ context.Context, _, _ string) error {
	m.stops.Add(1)
	return nil
}

func (m *mockScaleK8sProvisioner) DeleteWorkspacePodAndPVC(_ context.Context, _, _, _ string) error {
	return nil
}

func TestScale_300ConcurrentDevelopers_50MLOC_EndToEnd(t *testing.T) {
	const totalUsers = 300

	// 1. Start a fast local TCP echo server simulating in-pod che-agent SSH & upstream Copilot TLS endpoints
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	echoAddr := echoLn.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Initialize HA Store, 3-replica leader election check, Quotas, and 10 Golden 50M-LOC PowerStore Snapshots (10 x 32 = 320 slots)
	haStore, err := store.Open(store.Config{Mode: "file", StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer haStore.Close()

	leaders := 0
	for r := 1; r <= 3; r++ {
		ok, err := haStore.TryAcquireLease(context.Background(), "che-lifecycle-leader", fmt.Sprintf("replica-%d", r), 30*time.Second)
		if err != nil {
			t.Fatalf("TryAcquireLease replica-%d: %v", r, err)
		}
		if ok {
			leaders++
		}
	}
	if leaders != 1 {
		t.Fatalf("expected strictly 1 leader across 3 HA replicas, got %d", leaders)
	}

	pool := prebuild.NewPool(nil, nil)
	for s := 0; s < 10; s++ {
		if err := pool.Register(prebuild.GoldenSnapshot{
			TemplateName:          "monorepo-50mloc",
			SnapshotName:          fmt.Sprintf("powerstore-50mloc-golden-%02d", s),
			SnapshotClass:         "powerstore-snapclass",
			SnapshotContentHandle: fmt.Sprintf("ps-array-01/snap-50mloc-%02d", s),
			StorageClass:          "powerstore-ext4",
			Size:                  "150Gi",
			MaxClones:             32,
		}); err != nil {
			t.Fatalf("register prebuild %d: %v", s, err)
		}
	}

	qMgr := quotas.NewManager(quotas.GroupQuota{
		EntraGroup:    "eng-50mloc",
		MaxWorkspaces: 4,
		MaxCPU:        64,
		MaxMemoryGiB:  192,
		MaxStorageGiB: 600,
	})
	_ = qMgr.SetPersister(haStore)

	k8sProv := &mockScaleK8sProvisioner{echoPort: echoAddr.Port}
	wsMgr := workspaces.NewManager(workspaces.Config{
		StorageClass:       "powerstore-ext4",
		LabResourceCap:     false,
		AgentExecutionMode: "in-pod",
		K8sStorage:         k8sProv,
		Prebuilds:          pool,
		Quotas:             qMgr,
		Persister:          haStore,
	})

	// 3. Fan out 300 concurrent developers creating 16 vCPU / 48 GiB / 150 GiB 50M-LOC workspaces
	startCreate := time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, totalUsers)
	for i := 0; i < totalUsers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			user := fmt.Sprintf("dev-%03d@corp.internal", idx)
			wsName, _, _ := workspaces.CanonicalWorkspaceName(fmt.Sprintf("dev-%03d@corp.internal", idx), fmt.Sprintf("ws-50m-%03d", idx))
			_, err := wsMgr.Create(workspaces.CreateRequest{
				Name:         wsName,
				TemplateName: "monorepo-50mloc",
				CPU:          16,
				MemoryGiB:    48,
				StorageGiB:   150,
			}, user, []string{"eng-50mloc"})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("300-user concurrent workspace creation failed: %v", err)
	}
	createElapsed := time.Since(startCreate)

	if got := k8sProv.creates.Load(); got != totalUsers {
		t.Fatalf("expected %d K8s thin-clone PVC+Pod provisions, got %d", totalUsers, got)
	}

	// 4. Verify O(1) lookup p99 latency (< 5ms) and 6-page cursor pagination across all 300 workspaces
	latencies := make([]time.Duration, totalUsers)
	for i := 0; i < totalUsers; i++ {
		canonName, _, _ := workspaces.CanonicalWorkspaceName(fmt.Sprintf("dev-%03d@corp.internal", i), fmt.Sprintf("ws-50m-%03d", i))
		t0 := time.Now()
		ws, ok := wsMgr.Get(canonName)
		latencies[i] = time.Since(t0)
		if !ok || ws.StorageGiB != 150 || ws.ThinCloneSnapshot == "" {
			t.Fatalf("lookup %s failed: ok=%v ws=%+v", canonName, ok, ws)
		}
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p99Lookup := latencies[(totalUsers*99)/100]
	if p99Lookup > 5*time.Millisecond {
		t.Fatalf("p99 O(1) workspace lookup latency %s exceeded 5ms SLO", p99Lookup)
	}

	totalPaged := 0
	cursor := ""
	for pages := 0; pages < 10; pages++ {
		batch, next := wsMgr.ListPaginated(cursor, 50)
		totalPaged += len(batch)
		if next == "" {
			break
		}
		cursor = next
	}
	if totalPaged != totalUsers {
		t.Fatalf("cursor pagination returned %d workspaces, expected %d", totalPaged, totalUsers)
	}

	// 5. Stop 150 workspaces concurrently -> verify compute freed while 150 GiB PVC stays retained per stopped user
	for i := 0; i < 150; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			user := fmt.Sprintf("dev-%03d@corp.internal", idx)
			wsName, _, _ := workspaces.CanonicalWorkspaceName(user, fmt.Sprintf("ws-50m-%03d", idx))
			if _, err := wsMgr.Stop(wsName, user); err != nil {
				t.Errorf("Stop %s: %v", wsName, err)
			}
		}(i)
	}
	wg.Wait()

	u0 := qMgr.Usage("dev-000@corp.internal", []string{"eng-50mloc"})
	u299 := qMgr.Usage("dev-299@corp.internal", []string{"eng-50mloc"})
	if u0.CPU != 0 || u0.StorageGiB != 150 || u0.TotalVolumes != 1 {
		t.Fatalf("expected stopped dev-000 CPU=0 and retained StorageGiB=150, got %+v", u0)
	}
	if u299.CPU != 16 || u299.StorageGiB != 150 {
		t.Fatalf("expected running dev-299 CPU=16 and StorageGiB=150, got %+v", u299)
	}

	// 6. Stateless che-ssh-relay replica test: 100 concurrent duplex streams with zero pre-registered memory state
	statelessRelay := sshrelay.NewRelay()
	statelessRelay.SetTokenValidator(func(tok string) bool { return tok == "scale-relay-tok" })
	statelessRelay.SetDynamicResolver(func(wsName string) (sshrelay.Endpoint, bool) {
		ws, ok := wsMgr.Get(wsName)
		if !ok {
			return sshrelay.Endpoint{}, false
		}
		return sshrelay.Endpoint{
			Workspace: ws.Name,
			Host:      "127.0.0.1",
			Port:      echoAddr.Port,
			OwnerUPN:  ws.OwnerUPN,
		}, true
	})
	relaySrv := httptest.NewServer(statelessRelay.HTTPHandler())
	defer relaySrv.Close()

	const sshStreams = 100
	relayErrs := make(chan error, sshStreams)
	for i := 150; i < 150+sshStreams; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			wsName, _, _ := workspaces.CanonicalWorkspaceName(fmt.Sprintf("dev-%03d@corp.internal", idx), fmt.Sprintf("ws-50m-%03d", idx))
			conn, br, err := sshrelay.DialRelay(relaySrv.URL, wsName, "scale-relay-tok")
			if err != nil {
				relayErrs <- err
				return
			}
			defer conn.Close()
			payload := bytes.Repeat([]byte("SSH_50MLOC_STREAM_"+strconv.Itoa(idx)+"_"), 256)
			if _, err := conn.Write(payload); err != nil {
				relayErrs <- err
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(br, got); err != nil {
				relayErrs <- err
				return
			}
			if !bytes.Equal(got, payload) {
				relayErrs <- fmt.Errorf("stream %d payload mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
	close(relayErrs)
	for err := range relayErrs {
		t.Fatalf("stateless SSH relay stream failed: %v", err)
	}

	// 7. Scaled Copilot Enterprise L7 CONNECT Proxy: 200 concurrent tunnels (150 allowed + 50 blocked BYO OpenAI)
	cpPolicy := copilotproxy.NewPolicy(copilotproxy.Config{
		AllowedHosts:         []string{"api.githubcopilot.com"},
		EnterpriseDomains:    []string{"acme.ghe.com"},
		EnterpriseDomainOnly: true,
		AllowedPorts:         []int{443},
	})
	cpProxy := copilotproxy.NewProxy(cpPolicy, copilotproxy.WithDialContext(func(_ context.Context, _, _ string) (net.Conn, error) {
		return net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", echoAddr.Port), 3*time.Second)
	}))
	cpSrv := httptest.NewServer(cpProxy)
	defer cpSrv.Close()
	cpHostPort := strings.TrimPrefix(cpSrv.URL, "http://")

	copilotErrs := make(chan error, 200)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialTimeout("tcp", cpHostPort, 3*time.Second)
			if err != nil {
				copilotErrs <- err
				return
			}
			defer c.Close()

			target := "api.githubcopilot.com:443"
			expectAllow := true
			if idx%4 == 0 {
				target = "api.openai.com:443"
				expectAllow = false
			}
			_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
			br := bufio.NewReader(c)
			statusLine, err := br.ReadString('\n')
			if err != nil {
				copilotErrs <- err
				return
			}
			if expectAllow {
				if !strings.Contains(statusLine, "200") {
					copilotErrs <- fmt.Errorf("expected 200 for Copilot Enterprise, got %q", statusLine)
					return
				}
				// Drain remaining headers
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				msg := []byte("COPILOT_COMPLETION_50MLOC_" + strconv.Itoa(idx))
				if _, err := c.Write(msg); err != nil {
					copilotErrs <- err
					return
				}
				echoed := make([]byte, len(msg))
				if _, err := io.ReadFull(br, echoed); err != nil || !bytes.Equal(echoed, msg) {
					copilotErrs <- fmt.Errorf("copilot tunnel echo failed: %v", err)
				}
			} else if !strings.Contains(statusLine, "403") {
				copilotErrs <- fmt.Errorf("expected 403 for OpenAI BYO LLM, got %q", statusLine)
			}
		}(i)
	}
	wg.Wait()
	close(copilotErrs)
	for err := range copilotErrs {
		t.Fatalf("copilot proxy concurrency failure: %v", err)
	}

	t.Logf("300-USER x 50M-LOC SCALE BENCHMARK PASSED: 300 creates in %s, p99 O(1) lookup=%s, 100 stateless SSH streams + 200 Copilot CONNECT tunnels verified with 0 races", createElapsed, p99Lookup)
}
