// SPDX-License-Identifier: EPL-2.0

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHALifecycleReverseProxyRoundRobinAndFailover(t *testing.T) {
	makeReplica := func(id string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Che-Lifecycle-Replica", id)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"replica_id": id,
				"path":       r.URL.Path,
			})
		}))
	}

	r1 := makeReplica("che-lifecycle-1")
	defer r1.Close()
	r2 := makeReplica("che-lifecycle-2")
	defer r2.Close()
	r3 := makeReplica("che-lifecycle-3")
	defer r3.Close()

	pool := strings.Join([]string{r1.URL, r2.URL, r3.URL}, ",")
	consoleHandler := newConsoleHandler(pool, "", "/ide/", "vscode://vscode-remote/ssh-remote+che.test/projects")
	consoleSrv := httptest.NewServer(consoleHandler)
	defer consoleSrv.Close()

	seen := map[string]int{}
	for i := 0; i < 6; i++ {
		resp, err := http.Get(consoleSrv.URL + "/api/lifecycle/v1/ha/status")
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d status=%d", i, resp.StatusCode)
		}
		var doc map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()
		rep, _ := doc["replica_id"].(string)
		seen[rep]++
	}
	if len(seen) != 3 {
		t.Fatalf("expected all 3 replicas to serve round-robin traffic, got: %+v", seen)
	}

	// Terminate r1 and r2 abruptly and verify zero 502 errors across 10 consecutive requests!
	r1.Close()
	r2.Close()

	for i := 0; i < 10; i++ {
		resp, err := http.Get(consoleSrv.URL + "/api/lifecycle/v1/ha/status")
		if err != nil {
			t.Fatalf("post-failover request %d failed: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected zero-downtime HTTP 200 after killing 2/3 replicas, got %d on request %d", resp.StatusCode, i)
		}
		var doc map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&doc)
		_ = resp.Body.Close()
		if doc["replica_id"] != "che-lifecycle-3" {
			t.Fatalf("expected surviving replica che-lifecycle-3, got %v", doc["replica_id"])
		}
	}
}
