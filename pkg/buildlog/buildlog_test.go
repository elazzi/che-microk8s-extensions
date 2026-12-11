// SPDX-License-Identifier: EPL-2.0

package buildlog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildLog_AppendListAndSSEStreaming(t *testing.T) {
	store := NewStore(100, func() time.Time { return time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC) })
	srv := httptest.NewServer(store.HTTPHandler())
	defer srv.Close()

	// 1. Append initial log line via HTTP POST
	body, _ := json.Marshal(Entry{Workspace: "ws-go", Stage: "prebuild", Message: "cloned PowerStore snapshot"})
	resp, err := http.Post(srv.URL+"/v1/builds/log", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("post log failed: status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. Open SSE stream and confirm replay + live push
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/builds/stream?workspace=ws-go", nil)
	sResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer sResp.Body.Close()

	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = store.Append(Entry{Workspace: "ws-go", Stage: "agent", Message: "SSH ready on 10.244.0.15:2222"})
	}()

	scanner := bufio.NewScanner(sResp.Body)
	var seen []string
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			seen = append(seen, strings.TrimPrefix(line, "data: "))
			if len(seen) == 2 {
				cancel()
				break
			}
		}
	}
	if len(seen) != 2 || !strings.Contains(seen[0], "PowerStore") || !strings.Contains(seen[1], "SSH ready") {
		t.Fatalf("unexpected SSE stream events: %v", seen)
	}
}
